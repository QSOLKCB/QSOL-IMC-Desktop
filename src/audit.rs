//! Append-only session commitments. The caller retains the final hash separately.
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::authority::{Profile, Session};
use crate::contracts::{Action, ContractError, canonical_hash};
use crate::policy::Disposition;
use crate::receipts::{ExecutionEvidence, Receipt, ReceiptStatus};

const MAX_ROWS: u64 = 20_000;
const ROW_BYTES: u64 = 4096;
const GENESIS: &str = "qid-audit/1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultRecord {
    receipt_id: String,
    status: ReceiptStatus,
    decision: Disposition,
    executable_sha256: Option<String>,
    process: Option<ExecutionEvidence>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    session: String,
    profile: Profile,
    sequence: u64,
    previous: String,
    action_id: String,
    result: Option<ResultRecord>,
}

pub(crate) struct Journal {
    file: File,
    path: PathBuf,
    head: String,
    count: u64,
    failed: bool,
}

impl Journal {
    pub(crate) fn create(dir: &Path, session: &Session) -> io::Result<Self> {
        let path = dir.join(format!("qid-{}.jsonl", session.id));
        let file = OpenOptions::new()
            .append(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        Ok(Self {
            file,
            path,
            head: GENESIS.to_owned(),
            count: 0,
            failed: false,
        })
    }

    pub(crate) fn checkpoint(&self) -> Option<(PathBuf, String)> {
        (!self.failed && self.count > 0 && self.count.is_multiple_of(2))
            .then(|| (self.path.clone(), self.head.clone()))
    }

    pub(crate) fn append(
        &mut self,
        session: &Session,
        action: &Action,
        receipt: Option<&Receipt>,
        executable: Option<String>,
    ) -> Result<(), ContractError> {
        if self.failed
            || self.count >= MAX_ROWS
            || self.count.is_multiple_of(2) == receipt.is_some()
        {
            return Err(ContractError::AuthorityUnavailable);
        }
        self.failed = true;
        let row = Entry {
            session: session.id.clone(),
            profile: session.scope.profile(),
            sequence: self.count + 1,
            previous: self.head.clone(),
            action_id: action.id().to_owned(),
            result: receipt.map(|r| ResultRecord {
                receipt_id: r.receipt_id.clone(),
                status: r.status,
                decision: r.decision,
                executable_sha256: executable,
                process: r.evidence.clone(),
            }),
        };
        let mut line = serde_json::to_vec(&row).map_err(|_| ContractError::Serialization)?;
        line.push(b'\n');
        self.file
            .write_all(&line)
            .and_then(|_| self.file.sync_data())
            .map_err(|_| ContractError::AuthorityUnavailable)?;
        self.head = canonical_hash(&row)?;
        self.count += 1;
        self.failed = false;
        Ok(())
    }
}

fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid or incomplete QID audit chain",
    )
}

/// Verify the ordered commitments against a trusted checkpoint without dispatch.
pub fn verify(reader: impl Read, expected_head: &str) -> io::Result<u64> {
    let mut input = BufReader::new(reader);
    let mut line = Vec::new();
    let mut head = GENESIS.to_owned();
    let mut identity = None;
    let mut action = String::new();
    let mut count = 0;
    loop {
        line.clear();
        if input
            .by_ref()
            .take(ROW_BYTES)
            .read_until(b'\n', &mut line)?
            == 0
        {
            break;
        }
        count += 1;
        if count > MAX_ROWS || line.pop() != Some(b'\n') {
            return Err(invalid());
        }
        let row: Entry = serde_json::from_slice(&line).map_err(|_| invalid())?;
        let session = (&row.session, row.profile);
        let fixed = identity.get_or_insert_with(|| (row.session.clone(), row.profile));
        if session != (&fixed.0, fixed.1)
            || !digest(&row.session)
            || !digest(&row.action_id)
            || row.sequence != count
            || row.previous != head
            || serde_json::to_vec(&row).map_err(|_| invalid())? != line
        {
            return Err(invalid());
        }
        match &row.result {
            None if !count.is_multiple_of(2) => action.clone_from(&row.action_id),
            Some(r) if count.is_multiple_of(2) && action == row.action_id => {
                if !digest(&r.receipt_id)
                    || r.executable_sha256.as_deref().is_some_and(|v| !digest(v))
                    || r.process.as_ref().is_some_and(|p| {
                        r.executable_sha256.is_none()
                            || !digest(&p.stdout_sha256)
                            || !digest(&p.stderr_sha256)
                    })
                {
                    return Err(invalid());
                }
            }
            _ => return Err(invalid()),
        }
        head = canonical_hash(&row).map_err(|_| invalid())?;
    }
    if count == 0 || !count.is_multiple_of(2) || head != expected_head {
        return Err(invalid());
    }
    Ok(count / 2)
}
