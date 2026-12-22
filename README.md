![QSOL-IMC Desktop — QID-000 · The Convergence](assets/qsol-imc-desktop.svg)

# QSOL-IMC Desktop

A Linux workstation for human-directed AI, built for **Ubuntu 26.04 LTS, GNOME and Wayland**.
The Rust runtime checks proposed actions against local policy. The GTK4 interface
provides a live stop control alongside two offline experiments.

[Roadmap](ROADMAP.md) · [Convergence lab](docs/QID-000.md) · [Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [Contributing](CONTRIBUTING.md)

> **CAPABILITY != AUTHORITY**
> A model can propose an action. The local runtime decides whether it is permitted.
> Approval for a specific action never implies general control of the desktop.

Independent QSOL-IMC project. No affiliation with or endorsement by OpenAI.

## QID-001 — The Authority

Live approvals now expire and can be consumed once. The runtime records each
dispatch in a private, hash-linked journal. **Simulation remains the default.**
The [authority guide](docs/QID-001.md) covers expiry, audit retention, limits
and changes for library callers.

| To do this | Use |
|---|---|
| Stop live work | GTK4 **Authority → Revoke live authority**, TUI **x**, or `qsol-chatgpt revoke` |
| Clear the stop after the runtime exits | `qsol-chatgpt resume` |
| Verify a saved session offline | `qsol-chatgpt verify JOURNAL --head DIGEST` |

Stop blocks new work and requests cancellation. It cannot undo an OBS command
already sent. **Observer → Revoke simulated access** affects only the lab.

## Try the GTK4 desktop lab

**QID-000 — The Convergence** is an offline experiment. It works without an API key,
Rust build, screen sharing or a running model. From an Ubuntu desktop session, use
the distribution Python so it sees the system GTK bindings.

```bash
git clone https://github.com/QSOLKCB/QSOL-IMC-Desktop.git
cd QSOL-IMC-Desktop
sudo apt install python3-gi gir1.2-gtk-4.0
/usr/bin/python3 lab/desktop.py
```

1. In **Observer**, hide the project name. Repeat the observation to reuse the redacted preview.
2. Switch terminals. The displayed source must change even when the build stays the same.
3. Revoke simulated access. The preview clears and the controls lock until a new simulation starts.
4. Open **Replay** to check 1,000 synthetic observations and compare fresh and cached processing.

The separate **Authority** tab can stop the Rust runtime. It cannot start
a live action, issue a grant or resume execution.

## Run the lab without a display

Use Python 3.10+ on Linux. With Python installed, each command also works with
`python3` in place of `uv run --offline --no-project python`.

```bash
uv run --offline --no-project python -m unittest discover -s lab -v
uv run --offline --no-project python lab/replay.py
uv run --offline --no-project python lab/replay.py --benchmark
```

| Fixed workload | Expected result |
|---|---:|
| Matches against fresh output, including denials | 1,000 / 1,000 |
| Previews built | 83 |
| Previews reused | 867 |
| Observations blocked | 50 |
| Stale results in a deliberately incomplete comparison | 272 |

These counts apply to structured text in the lab. Timings, memory and the cost of real
screen processing require separate measurement. See the [experiment and integration contracts](docs/QID-000.md).

## What runs today

| Interface | Current boundary |
|---|---|
| [GTK4 lab](lab/desktop.py) | Offline experiments and a separate live stop control |
| [Rust CLI](src/main.rs) | Policy inspection, simulation and explicitly requested execution |
| [Ratatui](src/tui.rs) | Capability overview and live revocation |
| [Desktop capture](docs/SCREENCAST_PIPEWIRE.md) | User-mediated XDG Screenshot and bounded ScreenCast with PipeWire |
| [OBS](src/obs/) | Typed loopback requests for inspection, scene changes, recording and stream stop. Broadcast start is denied |
| [OpenAI](docs/OPENAI_ONLY.md) | Fixed API origin and credential-handle contracts. Live credentials and model requests remain disabled |

Keyboard and mouse injection, microphone access, autonomous loops, a live chat client
and general-purpose process execution remain future work. The narrow worker
allowlist does not extend to interpreters, arbitrary commands or build tools.

## Build the Rust runtime

The crate declares Rust 1.87 or newer. Use a current stable toolchain with
Clippy and rustfmt, a C build toolchain and Ubuntu's PipeWire development headers.

```bash
sudo apt install build-essential pkg-config libclang-dev libpipewire-0.3-dev bubblewrap
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
cargo build
./target/debug/qsol-chatgpt tui
```

Run a simulation first. The approval binds the exact frame and time limits.
Omitting `--execute` keeps the desktop untouched.

```bash
cargo run -- run \
  '{"schema_version":"qsol-chatgpt-proposal/1","kind":"screen.observe","args":{"max_frames":60,"max_duration_ms":5000}}' \
  --approve
```

<details>
<summary>Opt in to real observation on GNOME Wayland</summary>

For one screenshot, the XDG Screenshot portal provides a local PNG.
The broker validates it and records its hash, size and dimensions in receipt v4.

```bash
cargo run -- run \
  '{"schema_version":"qsol-chatgpt-proposal/1","kind":"screen.capture"}' \
  --execute
```

For sustained observation, select one window or monitor through the portal.
The allowed range is 1–300 frames and 500–30,000 milliseconds. The session uses
`PersistMode::DoNot` and retains no restore token.

```bash
cargo run -- run \
  '{"schema_version":"qsol-chatgpt-proposal/1","kind":"screen.observe","args":{"max_frames":60,"max_duration_ms":5000}}' \
  --approve --execute
```

The observer hashes mapped frames in order. Receipt v5 excludes raw pixels, titles,
portal paths, PipeWire descriptors and node IDs. Desktop images stay local.
The experiment never suppresses frames in this live audit chain.

</details>

## Exercise a bounded worker

The live default is `observe-only`. Use `developer` for a worker, `media` for
typed OBS actions, or `custom` with repeated `--permit KIND` entries. Profiles
never override a base policy denial. The following command explicitly runs
an isolated `printf` on a host with working Bubblewrap namespaces.

```bash
./target/debug/qsol-chatgpt run \
  '{"schema_version":"qsol-chatgpt-proposal/1","kind":"shell.exec","args":{"argv":["printf","hello"]}}' \
  --profile developer --approve --execute
```

Check the JSON receipt on stdout. A completed run reports five output bytes
and a digest. The journal path and final head appear on stderr. Keep the head
separately. The journal lives in the login runtime directory and may disappear
at logout. Verification reads the journal without launching the worker again.

```bash
./target/debug/qsol-chatgpt verify "$JOURNAL" --head "$HEAD_DIGEST"
```

Set `JOURNAL` and `HEAD_DIGEST` to the two printed values. If the system blocks
namespace setup, the operation fails. There is no direct execution fallback.

## Compatibility and trust

The original `qsol-chatgpt` crate and command, JSON schema IDs, proposal and receipt
versions remain stable. The [per-user lock](docs/INSTANCE_AUTHORITY.md) stays at
`/run/user/<uid>/qsol-chatgpt-authority.lock` so older and newer builds cannot each
take a separate execution lease.

OpenAI is the sole permitted model provider. The origin is fixed to
`https://api.openai.com`. Future credentials require opaque `cred:openai.*` handles
and OS secret storage. Browser sessions, raw keys in arguments or environment
variables, and alternate model hosts are outside the [credential contract](docs/SECRETS.md).

[Apache-2.0](LICENSE) · [Clean-room provenance](docs/PROVENANCE.md) · [Security](SECURITY.md)
