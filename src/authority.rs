//! Only the local controller can issue a live grant. No wire format for grants.
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::contracts::{Action, ContractError};
use crate::instance::{AuthorityInstanceGuard, InstanceError, validated_runtime_directory};
use crate::policy::{self, Disposition};

const MARKER: &str = "qsol-imc-desktop.revoked";
const MAX_TTL: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, Default, serde::Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    #[default]
    ObserveOnly,
    Developer,
    Media,
    Custom,
}

#[derive(Default)]
pub struct Scope {
    profile: Profile,
    permitted: Vec<String>,
}

impl Scope {
    pub fn new(profile: Profile, permitted: Vec<String>) -> Result<Self, ContractError> {
        if (profile == Profile::Custom) == permitted.is_empty()
            || permitted.len() > 32
            || permitted.iter().any(|kind| !known(kind))
        {
            return Err(ContractError::InvalidInput);
        }
        Ok(Self { profile, permitted })
    }

    pub fn profile(&self) -> Profile {
        self.profile
    }

    pub fn permits(&self, action: &Action) -> bool {
        let kind = action.kind();
        let observe = matches!(kind, "screen.capture" | "screen.observe");
        match self.profile {
            Profile::ObserveOnly => observe,
            Profile::Developer => observe || kind == "shell.exec",
            Profile::Media => observe || (kind.starts_with("obs.") && known(kind)),
            Profile::Custom => self.permitted.iter().any(|item| item == kind),
        }
    }
}

fn known(kind: &str) -> bool {
    matches!(
        kind,
        "screen.capture" | "screen.observe" | "shell.exec" | "obs.version.get"
        | "obs.scene.list" | "obs.scene.current" | "obs.scene.set" | "obs.record.start"
        | "obs.record.stop" | "obs.record.status" | "obs.stream.stop" | "obs.stream.status"
    )
}

fn marker() -> io::Result<PathBuf> {
    validated_runtime_directory().map(|p| p.join(MARKER)).map_err(io::Error::other)
}

fn blocked(path: &Path) -> bool {
    !matches!(fs::symlink_metadata(path), Err(e) if e.kind() == io::ErrorKind::NotFound)
}

pub fn is_revoked() -> io::Result<bool> {
    Ok(blocked(&marker()?))
}

pub fn revoke_all() -> io::Result<()> {
    match OpenOptions::new().create_new(true).write(true).mode(0o600).open(marker()?) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

pub fn resume() -> io::Result<()> {
    // A running or stale lease must never have its stop signal cleared.
    let _lease = AuthorityInstanceGuard::acquire().map_err(io::Error::other)?;
    fs::remove_file(marker()?)
}

#[derive(Clone, Default)]
pub(crate) struct Stop {
    path: Option<PathBuf>,
    local: Arc<AtomicBool>,
}

impl Stop {
    pub(crate) fn live(dir: &Path) -> Self {
        Self { path: Some(dir.join(MARKER)), ..Self::default() }
    }

    pub(crate) fn revoke(&self) {
        self.local.store(true, Ordering::SeqCst);
    }

    pub(crate) fn stopped(&self) -> bool {
        if self.local.load(Ordering::SeqCst) {
            return true;
        }
        if self.path.as_ref().is_some_and(|path| blocked(path)) {
            self.revoke();
            return true;
        }
        false
    }

    pub(crate) async fn cancelled(&self) {
        while !self.stopped() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

pub struct Grant {
    nonce: u64,
    until_ms: u64,
    tag: [u8; 32],
}

pub(crate) struct Session {
    pub(crate) id: String,
    pub(crate) scope: Scope,
    key: Zeroizing<[u8; 32]>,
    start: Instant,
    serial: AtomicU64,
}

impl Session {
    pub(crate) fn new(scope: Scope) -> Result<Self, InstanceError> {
        let mut key = Zeroizing::new([0u8; 32]);
        File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut *key))
            .map_err(|_| InstanceError::SessionUnavailable)?;
        Ok(Self {
            id: format!("{:x}", Sha256::digest(key.as_slice())),
            key,
            scope,
            start: Instant::now(),
            serial: AtomicU64::new(0),
        })
    }

    fn mac(&self, action: &Action, nonce: u64, until: u64) -> Result<Hmac<Sha256>, ContractError> {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.key.as_slice())
            .map_err(|_| ContractError::AuthorityUnavailable)?;
        mac.update(b"qid-grant/1");
        mac.update(self.id.as_bytes());
        mac.update(action.id().as_bytes());
        mac.update(&nonce.to_be_bytes());
        mac.update(&until.to_be_bytes());
        Ok(mac)
    }

    pub(crate) fn issue(&self, action: &Action, ttl: Duration) -> Result<Grant, ContractError> {
        if ttl.as_millis() == 0 || ttl > MAX_TTL || !self.scope.permits(action)
            || policy::evaluate(action).disposition != Disposition::ApprovalRequired
        {
            return Err(ContractError::InvalidInput);
        }
        let until_ms = u64::try_from((self.start.elapsed() + ttl).as_millis())
            .map_err(|_| ContractError::AuthorityUnavailable)?;
        let nonce = self.serial.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
            n.checked_add(1).filter(|&v| v < u64::MAX)
        }).map_err(|_| ContractError::AuthorityUnavailable)? + 1;
        let tag = self.mac(action, nonce, until_ms)?.finalize().into_bytes().into();
        Ok(Grant { nonce, until_ms, tag })
    }

    pub(crate) fn consume(&self, action: &Action, grant: &Grant) -> bool {
        let Ok(mac) = self.mac(action, grant.nonce, grant.until_ms) else {
            return false;
        };
        mac.verify_slice(&grant.tag).is_ok()
            && self.start.elapsed().as_millis() < u128::from(grant.until_ms)
            && self.serial.compare_exchange(
                grant.nonce, grant.nonce + 1, Ordering::SeqCst, Ordering::SeqCst
            ).is_ok()
    }
}
