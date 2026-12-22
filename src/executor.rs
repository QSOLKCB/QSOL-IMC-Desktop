use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::authority::Stop;
use crate::contracts::Action;
use crate::receipts::ExecutionEvidence;

const TIMEOUT: Duration = Duration::from_secs(5);
const LIMIT: usize = 64 * 1024;
const SANDBOX: &str = "/usr/bin/bwrap";

pub(crate) fn program(argv: &[&str]) -> Option<&'static str> {
    match argv {
        ["true" | "/usr/bin/true"] => Some("/usr/bin/true"),
        ["false" | "/usr/bin/false"] => Some("/usr/bin/false"),
        ["sleep" | "/usr/bin/sleep", delay] if delay.parse::<u8>().is_ok_and(|n| n <= 60) => {
            Some("/usr/bin/sleep")
        }
        ["printf" | "/usr/bin/printf", text] if !text.starts_with('-') && !text.contains('%') => {
            Some("/usr/bin/printf")
        }
        ["printf" | "/usr/bin/printf", "%s" | "%s\\n", _] => Some("/usr/bin/printf"),
        _ => None,
    }
}

fn trusted(path: &str) -> io::Result<File> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o6022 != 0
        || fs::canonicalize(path)? != std::path::Path::new(path)
    {
        return Err(io::Error::other("untrusted executable"));
    }
    Ok(file)
}

pub(crate) fn execute(
    action: &Action,
    stop: &Stop,
    executable: &mut Option<String>,
) -> Result<ExecutionEvidence, &'static str> {
    let unavailable = "sandbox_unavailable";
    if action.kind() != "shell.exec" || !action.credential_handles().is_empty() {
        return Err("invalid_worker");
    }
    let argv = action
        .args()
        .get("argv")
        .and_then(Value::as_array)
        .and_then(|a| a.iter().map(Value::as_str).collect::<Option<Vec<_>>>())
        .ok_or("invalid_argv")?;
    let path = program(&argv).ok_or("invalid_argv")?;
    trusted(SANDBOX).map_err(|_| unavailable)?;
    let mut file = trusted(path).map_err(|_| unavailable)?;
    let mut hash = Sha256::new();
    io::copy(&mut file, &mut hash).map_err(|_| unavailable)?;
    *executable = Some(format!("{:x}", hash.finalize()));

    let mut command = Command::new(SANDBOX);
    command
        .env_clear()
        .current_dir("/")
        .args([
            "--die-with-parent",
            "--new-session",
            "--unshare-all",
            "--cap-drop",
            "ALL",
            "--ro-bind",
            "/usr/lib",
            "/usr/lib",
            "--symlink",
            "usr/lib",
            "/lib",
            "--ro-bind-try",
            "/usr/lib64",
            "/usr/lib64",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--ro-bind",
            path,
            "/worker",
            "--dir",
            "/work",
            "--chdir",
            "/work",
            "--setenv",
            "LC_ALL",
            "C",
            "--",
            "/worker",
        ])
        .args(&argv[1..]);
    supervise(command, stop, TIMEOUT)
}

#[derive(Default)]
struct Output {
    hash: Sha256,
    bytes: usize,
    eof: bool,
}

impl Output {
    fn drain(&mut self, stream: &mut UnixStream) -> Result<(), &'static str> {
        if self.eof {
            return Ok(());
        }
        let mut block = Zeroizing::new([0_u8; 8192]);
        loop {
            match stream.read(&mut block[..]) {
                Ok(0) => {
                    self.eof = true;
                    return Ok(());
                }
                Ok(n) if n <= LIMIT - self.bytes => {
                    self.bytes += n;
                    self.hash.update(&block[..n]);
                }
                Ok(_) => return Err("output_limit"),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(_) => return Err("output_read_failed"),
            }
        }
    }
}

// No detached reader threads. Bubblewrap's PID namespace and parent-death
// signal cover descendants when the supervisor is killed.
struct Worker(Child);

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn pipe() -> Result<(UnixStream, Stdio), &'static str> {
    let (reader, writer) = UnixStream::pair().map_err(|_| "pipe_failed")?;
    reader.set_nonblocking(true).map_err(|_| "pipe_failed")?;
    Ok((reader, Stdio::from(OwnedFd::from(writer))))
}

fn supervise(
    mut command: Command,
    stop: &Stop,
    timeout: Duration,
) -> Result<ExecutionEvidence, &'static str> {
    let (mut stdout, out) = pipe()?;
    let (mut stderr, err) = pipe()?;
    let deadline = Instant::now() + timeout;
    if stop.stopped() {
        return Err("revoked");
    }
    let mut worker = Worker(
        command
            .stdin(Stdio::null())
            .stdout(out)
            .stderr(err)
            .spawn()
            .map_err(|_| "spawn_failed")?,
    );
    drop(command);
    let mut out = Output::default();
    let mut err = Output::default();
    loop {
        if stop.stopped() {
            return Err("revoked");
        }
        if Instant::now() >= deadline {
            return Err("time_limit");
        }
        out.drain(&mut stdout)?;
        err.drain(&mut stderr)?;
        if let Some(status) = worker.0.try_wait().map_err(|_| "wait_failed")? {
            if out.eof && err.eof {
                return Ok(ExecutionEvidence {
                    exit_code: status.code(),
                    stdout_sha256: format!("{:x}", out.hash.finalize()),
                    stdout_bytes: out.bytes,
                    stderr_sha256: format!("{:x}", err.hash.finalize()),
                    stderr_bytes: err.bytes,
                });
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(path: &str) -> Command {
        let mut cmd = Command::new(path);
        cmd.env_clear();
        cmd
    }

    #[test]
    fn bounded_capture_and_cleanup() {
        let stop = Stop::default();
        let mut echo = fixture("/usr/bin/printf");
        echo.arg("hello");
        let result = supervise(echo, &stop, TIMEOUT);
        assert_eq!(result.map(|r| r.stdout_bytes), Ok(5));
        assert_eq!(
            supervise(fixture("/usr/bin/yes"), &stop, TIMEOUT),
            Err("output_limit")
        );
        let mut slow = fixture("/usr/bin/sleep");
        slow.arg("10");
        assert_eq!(
            supervise(slow, &stop, Duration::from_millis(30)),
            Err("time_limit")
        );
    }

    #[test]
    fn revoke_running_worker() {
        let stop = Stop::default();
        let signal = stop.clone();
        let mut command = fixture("/usr/bin/sleep");
        command.arg("20");
        let worker = std::thread::spawn(move || supervise(command, &stop, TIMEOUT));
        std::thread::sleep(Duration::from_millis(50));
        signal.revoke();
        assert!(matches!(worker.join(), Ok(Err("revoked"))));
    }

    #[test]
    #[ignore = "Requires Bubblewrap and unprivileged namespaces"]
    fn bubblewrap_worker() -> Result<(), Box<dyn std::error::Error>> {
        let action = crate::input::parse(
            r#"{"schema_version":"qsol-chatgpt-proposal/1","kind":"shell.exec","args":{"argv":["printf","hello"]}}"#,
        )?;
        let mut hash = None;
        let output = execute(&action, &Stop::default(), &mut hash)?;
        assert_eq!(hash.as_deref().map(str::len), Some(64));
        if std::env::var_os("QID_TEST_EXPECT_NAMESPACE_DENIAL").is_some() {
            assert_ne!(output.exit_code, Some(0));
            assert_eq!(output.stdout_bytes, 0);
            assert!(output.stderr_bytes > 0);
            return Ok(());
        }
        assert_eq!(output.exit_code, Some(0));
        assert_eq!(output.stdout_bytes, 5);
        assert_eq!(output.stderr_bytes, 0);
        let expected = Sha256::digest(b"hello");
        assert_eq!(output.stdout_sha256, format!("{expected:x}"));
        Ok(())
    }
}
