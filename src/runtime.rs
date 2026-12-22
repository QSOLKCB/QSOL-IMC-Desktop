use crate::audit::Journal;
use crate::authority::{Grant, Profile, Scope, Session, Stop};
use crate::contracts::{Action, Approval, ContractError};
use crate::desktop;
use crate::executor;
use crate::instance::{AuthorityInstanceGuard, InstanceError};
use crate::obs::{self, ObsConnectionConfig};
use crate::policy::{self, Disposition};
use crate::receipts::{Receipt, ReceiptStatus};
use crate::screencast;
use crate::secrets::SecretStore;
use std::sync::Mutex;
use std::time::Duration;

pub struct Runtime {
    execute_effects: bool,
    obs: Option<ObsRuntime>,
    stop: Stop,
    live: Option<Live>,
}

struct Live {
    session: Session,
    journal: Mutex<Journal>,
    _lease: AuthorityInstanceGuard,
}

struct ObsRuntime {
    config: ObsConnectionConfig,
    secrets: SecretStore,
}

impl Runtime {
    pub fn simulated() -> Self {
        Self {
            execute_effects: false,
            obs: None,
            stop: Stop::default(),
            live: None,
        }
    }

    pub fn effectful() -> Result<Self, InstanceError> {
        Self::with_scope(Scope::default(), None)
    }

    pub fn effectful_with_obs(
        config: ObsConnectionConfig,
        secrets: SecretStore,
    ) -> Result<Self, InstanceError> {
        let scope =
            Scope::new(Profile::Media, vec![]).map_err(|_| InstanceError::SessionUnavailable)?;
        Self::with_scope(scope, Some((config, secrets)))
    }

    pub fn with_scope(
        scope: Scope,
        obs: Option<(ObsConnectionConfig, SecretStore)>,
    ) -> Result<Self, InstanceError> {
        let dir = crate::instance::validated_runtime_directory()?;
        let lease = AuthorityInstanceGuard::acquire_in(&dir)?;
        let session = Session::new(scope)?;
        let journal =
            Journal::create(&dir, &session).map_err(|_| InstanceError::SessionUnavailable)?;
        Ok(Self {
            execute_effects: true,
            stop: Stop::live(&dir),
            obs: obs.map(|(config, secrets)| ObsRuntime { config, secrets }),
            live: Some(Live {
                session,
                journal: Mutex::new(journal),
                _lease: lease,
            }),
        })
    }

    pub fn revoke(&self) {
        self.stop.revoke();
    }

    pub fn checkpoint(&self) -> Option<(std::path::PathBuf, String)> {
        self.live.as_ref()?.journal.lock().ok()?.checkpoint()
    }

    /// Trusted human controller only. Supersedes any outstanding grant.
    pub fn approve(&self, action: &Action, ttl: Duration) -> Result<Grant, ContractError> {
        let live = self
            .live
            .as_ref()
            .ok_or(ContractError::AuthorityUnavailable)?;
        if self.stop.stopped() {
            return Err(ContractError::AuthorityUnavailable);
        }
        live.session.issue(action, ttl)
    }

    /// Legacy wire approvals are simulation fixtures only.
    pub fn run(
        &self,
        action: &Action,
        approval: Option<&Approval>,
    ) -> Result<Receipt, ContractError> {
        self.dispatch(action, approval, None)
    }

    pub fn run_granted(
        &self,
        action: &Action,
        grant: Option<&Grant>,
    ) -> Result<Receipt, ContractError> {
        self.dispatch(action, None, grant)
    }

    fn dispatch(
        &self,
        action: &Action,
        legacy: Option<&Approval>,
        grant: Option<&Grant>,
    ) -> Result<Receipt, ContractError> {
        let mut executable = None;
        let Some(live) = &self.live else {
            let approved = !self.execute_effects && legacy.is_some_and(|a| a.permits(action));
            return self.decide(action, approved, &mut executable);
        };
        let mut journal = live
            .journal
            .lock()
            .map_err(|_| ContractError::AuthorityUnavailable)?;
        journal.append(&live.session, action, None, None)?;
        let approved = grant.is_some_and(|g| live.session.consume(action, g));
        let receipt = self.decide(action, approved, &mut executable)?;
        journal.append(&live.session, action, Some(&receipt), executable)?;
        Ok(receipt)
    }

    fn decide(
        &self,
        action: &Action,
        approved: bool,
        executable: &mut Option<String>,
    ) -> Result<Receipt, ContractError> {
        let decision = policy::evaluate(action);
        let deny = |code| {
            receipt_without_evidence(action, Disposition::Deny, ReceiptStatus::Denied, Some(code))
        };
        if decision.disposition == Disposition::Deny {
            return deny(decision.code);
        }
        if self.stop.stopped() {
            return deny("revoked");
        }
        if self
            .live
            .as_ref()
            .is_some_and(|l| !l.session.scope.permits(action))
        {
            return deny("outside_profile");
        }
        if decision.disposition == Disposition::ApprovalRequired && !approved {
            return receipt_without_evidence(
                action,
                decision.disposition,
                ReceiptStatus::ApprovalRequired,
                Some("approval_missing_or_mismatched"),
            );
        }
        if !self.execute_effects {
            return receipt_without_evidence(
                action,
                decision.disposition,
                ReceiptStatus::Simulated,
                None,
            );
        }
        let decision = decision.disposition;
        let result = match action.kind() {
            "screen.capture" => self.execute_desktop_capture(action, decision),
            "screen.observe" => self.execute_screencast(action, decision),
            "shell.exec" => match executor::execute(action, &self.stop, executable) {
                Ok(evidence) => {
                    let status = if evidence.exit_code == Some(0) {
                        ReceiptStatus::Completed
                    } else {
                        ReceiptStatus::Failed
                    };
                    Receipt::new(action, decision, status, Some(evidence), None)
                }
                Err(code) => {
                    Receipt::new(action, decision, ReceiptStatus::Failed, None, Some(code))
                }
            },
            kind if kind.starts_with("obs.") => self.execute_obs(action, decision),
            _ => Receipt::new(
                action,
                decision,
                ReceiptStatus::Unsupported,
                None,
                Some("executor_unsupported"),
            ),
        };
        if self.stop.stopped() {
            return receipt_without_evidence(
                action,
                decision,
                ReceiptStatus::Failed,
                Some("revoked"),
            );
        }
        result
    }

    fn execute_desktop_capture(
        &self,
        action: &Action,
        decision: Disposition,
    ) -> Result<Receipt, ContractError> {
        match desktop::capture_live(self.stop.clone()) {
            Ok(evidence) => Receipt::new_desktop(
                action,
                decision,
                ReceiptStatus::Completed,
                Some(evidence),
                None,
            ),
            Err(desktop::DesktopError::PortalDenied) => Receipt::new_desktop(
                action,
                decision,
                ReceiptStatus::Denied,
                None,
                Some("desktop_capture_denied"),
            ),
            Err(desktop::DesktopError::InvalidPortalUri | desktop::DesktopError::InvalidPng) => {
                Receipt::new_desktop(
                    action,
                    decision,
                    ReceiptStatus::Failed,
                    None,
                    Some("desktop_capture_invalid_artifact"),
                )
            }
            Err(desktop::DesktopError::ScreenshotTooLarge) => Receipt::new_desktop(
                action,
                decision,
                ReceiptStatus::Failed,
                None,
                Some("desktop_capture_too_large"),
            ),
            Err(
                desktop::DesktopError::RuntimeUnavailable
                | desktop::DesktopError::PortalThreadFailed
                | desktop::DesktopError::PortalFailed
                | desktop::DesktopError::ScreenshotOpenFailed,
            ) => Receipt::new_desktop(
                action,
                decision,
                ReceiptStatus::Failed,
                None,
                Some("desktop_capture_failed"),
            ),
        }
    }

    fn execute_screencast(
        &self,
        action: &Action,
        decision: Disposition,
    ) -> Result<Receipt, ContractError> {
        match screencast::observe_live(action, self.stop.clone()) {
            Ok(evidence) => Receipt::new_screencast(
                action,
                decision,
                ReceiptStatus::Completed,
                Some(evidence),
                None,
            ),
            Err(screencast::ScreencastError::InvalidAction) => Receipt::new_screencast(
                action,
                decision,
                ReceiptStatus::Denied,
                None,
                Some("screen_observe_invalid_action"),
            ),
            Err(screencast::ScreencastError::PortalDenied) => Receipt::new_screencast(
                action,
                decision,
                ReceiptStatus::Denied,
                None,
                Some("screen_observe_denied"),
            ),
            Err(screencast::ScreencastError::UnexpectedStreamCount) => Receipt::new_screencast(
                action,
                decision,
                ReceiptStatus::Failed,
                None,
                Some("screen_observe_unexpected_stream_count"),
            ),
            Err(screencast::ScreencastError::FormatUnavailable) => Receipt::new_screencast(
                action,
                decision,
                ReceiptStatus::Failed,
                None,
                Some("screen_observe_format_unavailable"),
            ),
            Err(screencast::ScreencastError::FormatChanged) => Receipt::new_screencast(
                action,
                decision,
                ReceiptStatus::Failed,
                None,
                Some("screen_observe_format_changed"),
            ),
            Err(screencast::ScreencastError::CorruptedFrame) => Receipt::new_screencast(
                action,
                decision,
                ReceiptStatus::Failed,
                None,
                Some("screen_observe_corrupted_frame"),
            ),
            Err(screencast::ScreencastError::UnmappableFrame) => Receipt::new_screencast(
                action,
                decision,
                ReceiptStatus::Failed,
                None,
                Some("screen_observe_unmappable_frame"),
            ),
            Err(screencast::ScreencastError::FrameBoundsExceeded) => Receipt::new_screencast(
                action,
                decision,
                ReceiptStatus::Failed,
                None,
                Some("screen_observe_frame_bounds_exceeded"),
            ),
            Err(screencast::ScreencastError::DeadlineExceeded) => Receipt::new_screencast(
                action,
                decision,
                ReceiptStatus::Failed,
                None,
                Some("screen_observe_deadline_exceeded"),
            ),
            Err(screencast::ScreencastError::NoFramesObserved) => Receipt::new_screencast(
                action,
                decision,
                ReceiptStatus::Failed,
                None,
                Some("screen_observe_no_frames"),
            ),
            Err(
                screencast::ScreencastError::WorkerThreadFailed
                | screencast::ScreencastError::RuntimeUnavailable
                | screencast::ScreencastError::PortalFailed
                | screencast::ScreencastError::PipeWireFailed,
            ) => Receipt::new_screencast(
                action,
                decision,
                ReceiptStatus::Failed,
                None,
                Some("screen_observe_failed"),
            ),
        }
    }

    fn execute_obs(
        &self,
        action: &Action,
        decision: Disposition,
    ) -> Result<Receipt, ContractError> {
        let Some(obs_runtime) = &self.obs else {
            return Receipt::new_obs(
                action,
                decision,
                ReceiptStatus::Unsupported,
                None,
                Some("obs_not_configured"),
            );
        };
        match obs::execute(
            action,
            &obs_runtime.config,
            &obs_runtime.secrets,
            &self.stop,
        ) {
            Ok(evidence) => Receipt::new_obs(
                action,
                decision,
                ReceiptStatus::Completed,
                Some(evidence),
                None,
            ),
            Err(obs::ObsError::UnsupportedAction | obs::ObsError::UnsupportedRequest) => {
                Receipt::new_obs(
                    action,
                    decision,
                    ReceiptStatus::Unsupported,
                    None,
                    Some("obs_request_unsupported"),
                )
            }
            Err(obs::ObsError::InvalidArguments | obs::ObsError::CredentialBindingMismatch) => {
                Receipt::new_obs(
                    action,
                    decision,
                    ReceiptStatus::Denied,
                    None,
                    Some("obs_invalid_or_unbound_action"),
                )
            }
            Err(obs::ObsError::MissingCredential) => Receipt::new_obs(
                action,
                decision,
                ReceiptStatus::Failed,
                None,
                Some("obs_credential_missing"),
            ),
            Err(obs::ObsError::AuthenticationRequired) => Receipt::new_obs(
                action,
                decision,
                ReceiptStatus::Failed,
                None,
                Some("obs_authentication_required"),
            ),
            Err(obs::ObsError::ConnectionFailed | obs::ObsError::HandshakeFailed) => {
                Receipt::new_obs(
                    action,
                    decision,
                    ReceiptStatus::Failed,
                    None,
                    Some("obs_connection_failed"),
                )
            }
            Err(obs::ObsError::ProtocolFailed | obs::ObsError::RequestFailed) => Receipt::new_obs(
                action,
                decision,
                ReceiptStatus::Failed,
                None,
                Some("obs_protocol_or_request_failed"),
            ),
            Err(obs::ObsError::ResponseTooLarge) => Receipt::new_obs(
                action,
                decision,
                ReceiptStatus::Failed,
                None,
                Some("obs_response_too_large"),
            ),
            Err(obs::ObsError::DeadlineExceeded) => Receipt::new_obs(
                action,
                decision,
                ReceiptStatus::Failed,
                None,
                Some("obs_deadline_exceeded"),
            ),
            Err(obs::ObsError::EndpointBindingMismatch) => Receipt::new_obs(
                action,
                decision,
                ReceiptStatus::Denied,
                None,
                Some("obs_endpoint_binding_mismatch"),
            ),
        }
    }

    #[cfg(test)]
    fn effectful_for_test() -> Self {
        Self {
            execute_effects: true,
            obs: None,
            stop: Stop::default(),
            live: None,
        }
    }
}

fn receipt_without_evidence(
    action: &Action,
    decision: Disposition,
    status: ReceiptStatus,
    error_code: Option<&'static str>,
) -> Result<Receipt, ContractError> {
    if action.kind() == "screen.capture" {
        Receipt::new_desktop(action, decision, status, None, error_code)
    } else if action.kind() == "screen.observe" {
        Receipt::new_screencast(action, decision, status, None, error_code)
    } else if action.kind().starts_with("obs.") {
        Receipt::new_obs(action, decision, status, None, error_code)
    } else {
        Receipt::new(action, decision, status, None, error_code)
    }
}

#[cfg(test)]
mod tests {
    use crate::contracts::{Approval, ProposedAction};
    use crate::receipts::{
        DESKTOP_RECEIPT_SCHEMA_VERSION, OBS_RECEIPT_SCHEMA_VERSION, ReceiptStatus,
        SCREENCAST_RECEIPT_SCHEMA_VERSION,
    };

    use super::*;

    fn action(json: &str) -> Action {
        let proposal: ProposedAction = match serde_json::from_str(json) {
            Ok(value) => value,
            Err(error) => panic!("fixture must parse: {error}"),
        };
        match proposal.normalize() {
            Ok(value) => value,
            Err(error) => panic!("fixture must normalize: {error}"),
        }
    }

    #[test]
    fn approval_must_bind_to_exact_action() {
        let first = action(
            r#"{"schema_version":"qsol-chatgpt-proposal/1","kind":"shell.exec","args":{"argv":["printf","one"]}}"#,
        );
        let second = action(
            r#"{"schema_version":"qsol-chatgpt-proposal/1","kind":"shell.exec","args":{"argv":["printf","two"]}}"#,
        );
        let approval = Approval::allow_once(&first, "human");
        let receipt = Runtime::simulated().run(&second, Some(&approval));
        assert_eq!(
            receipt.ok().map(|r| r.status),
            Some(ReceiptStatus::ApprovalRequired)
        );
    }

    #[test]
    fn approved_effect_is_only_simulated_by_default() {
        let action = action(
            r#"{"schema_version":"qsol-chatgpt-proposal/1","kind":"shell.exec","args":{"argv":["printf","hello"]}}"#,
        );
        let approval = Approval::allow_once(&action, "human");
        let receipt = Runtime::simulated().run(&action, Some(&approval));
        assert_eq!(
            receipt.ok().map(|r| r.status),
            Some(ReceiptStatus::Simulated)
        );
    }

    #[test]
    fn live_obs_action_without_config_is_unsupported() {
        let action = action(
            r#"{"schema_version":"qsol-chatgpt-proposal/1","kind":"obs.scene.list","args":{"obs_port":4455}}"#,
        );
        let receipt = Runtime::effectful_for_test().run(&action, None);
        match receipt {
            Ok(receipt) => {
                assert_eq!(receipt.status, ReceiptStatus::Unsupported);
                assert_eq!(receipt.schema_version, OBS_RECEIPT_SCHEMA_VERSION);
            }
            Err(error) => panic!("unexpected receipt error: {error}"),
        }
    }

    #[test]
    fn stream_start_cannot_be_overridden_by_approval() {
        let action = action(
            r#"{"schema_version":"qsol-chatgpt-proposal/1","kind":"obs.stream.start","args":{"obs_port":4455}}"#,
        );
        let approval = Approval::allow_once(&action, "human");
        let receipt = Runtime::simulated().run(&action, Some(&approval));
        assert_eq!(receipt.ok().map(|r| r.status), Some(ReceiptStatus::Denied));
    }

    #[test]
    fn simulated_screen_capture_uses_desktop_receipt_contract() {
        let action =
            action(r#"{"schema_version":"qsol-chatgpt-proposal/1","kind":"screen.capture"}"#);
        let receipt = Runtime::simulated().run(&action, None);
        assert_eq!(
            receipt.ok().map(|value| value.schema_version),
            Some(DESKTOP_RECEIPT_SCHEMA_VERSION)
        );
    }

    #[test]
    fn sustained_observation_requires_approval_and_uses_v5() {
        let action = action(
            r#"{"schema_version":"qsol-chatgpt-proposal/1","kind":"screen.observe","args":{"max_frames":60,"max_duration_ms":5000}}"#,
        );
        let missing = Runtime::simulated().run(&action, None);
        match missing {
            Ok(receipt) => {
                assert_eq!(receipt.schema_version, SCREENCAST_RECEIPT_SCHEMA_VERSION);
                assert_eq!(receipt.status, ReceiptStatus::ApprovalRequired);
            }
            Err(error) => panic!("unexpected receipt error: {error}"),
        }
        let approval = Approval::allow_once(&action, "human");
        let simulated = Runtime::simulated().run(&action, Some(&approval));
        assert_eq!(
            simulated.ok().map(|receipt| receipt.status),
            Some(ReceiptStatus::Simulated)
        );
    }
}

#[cfg(test)]
mod authority_tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn live_gate_journal_and_marker() -> Result<(), Box<dyn std::error::Error>> {
        let session = Session::new(Scope::new(Profile::Media, vec![])?)?;
        let dir = std::env::temp_dir().join(format!("qid-test-{}", session.id));
        fs::create_dir(&dir)?;
        let journal = Journal::create(&dir, &session)?;
        assert!(Journal::create(&dir, &session).is_err());
        let runtime = Runtime {
            execute_effects: true,
            stop: Stop::live(&dir),
            obs: None,
            live: Some(Live {
                session,
                journal: Mutex::new(journal),
                _lease: AuthorityInstanceGuard::acquire_in(&dir)?,
            }),
        };
        // No OBS transport is configured, so an admitted request stops at the broker.
        let action = crate::input::parse(
            r#"{"schema_version":"qsol-chatgpt-proposal/1","kind":"obs.scene.set","args":{"obs_port":4455,"scene_name":"PrivateScene"}}"#,
        )?;
        let legacy = Approval::allow_once(&action, "local-human");
        assert_eq!(
            runtime.run(&action, Some(&legacy))?.status,
            ReceiptStatus::ApprovalRequired
        );
        let grant = runtime.approve(&action, Duration::from_secs(10))?;
        let accepted = runtime.run_granted(&action, Some(&grant))?;
        assert_eq!(accepted.status, ReceiptStatus::Unsupported);
        assert_eq!(
            runtime.run_granted(&action, Some(&grant))?.status,
            ReceiptStatus::ApprovalRequired
        );
        let pending = runtime.approve(&action, Duration::from_secs(10))?;
        let marker = dir.join("qsol-imc-desktop.revoked");
        fs::write(&marker, [])?;
        let denied = runtime.run_granted(&action, Some(&pending))?;
        assert_eq!(denied.error_code, Some("revoked"));
        fs::remove_file(marker)?;
        assert!(runtime.approve(&action, Duration::from_secs(1)).is_err());
        let (file, head) = runtime.checkpoint().ok_or("checkpoint missing")?;
        assert_eq!(fs::metadata(&file)?.permissions().mode() & 0o077, 0);
        let raw = fs::read_to_string(&file)?;
        assert!(!raw.contains("PrivateScene"));
        assert!(!raw.contains("local-human"));
        assert!(raw.contains(&accepted.receipt_id));
        assert_eq!(crate::audit::verify(raw.as_bytes(), &head)?, 4);
        assert!(crate::audit::verify(raw.as_bytes(), &"0".repeat(64)).is_err());
        let changed = raw.replace("unsupported", "completed");
        assert!(crate::audit::verify(changed.as_bytes(), &head).is_err());
        let lines = raw.split_inclusive('\n').collect::<Vec<_>>();
        for edited in [
            lines[..6].concat(),
            lines[..7].concat(),
            lines[2..].concat(),
            lines.iter().rev().copied().collect(),
            raw.repeat(2),
            "x".repeat(4097),
        ] {
            assert!(crate::audit::verify(edited.as_bytes(), &head).is_err());
        }
        drop(runtime);
        fs::remove_file(file)?;
        fs::remove_dir(dir)?;
        Ok(())
    }
}
