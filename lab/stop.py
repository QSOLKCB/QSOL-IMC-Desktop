"""Stop-only signal shared with Rust. There is deliberately no clear operation."""

import os
import stat
from pathlib import Path


def request_stop():
    uid = os.getuid()
    runtime = Path("/run/user") / str(uid)
    if Path(os.environ.get("XDG_RUNTIME_DIR", runtime)) != runtime:
        raise OSError("Unexpected runtime directory")
    directory = os.open(runtime, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if info.st_uid != uid or stat.S_IMODE(info.st_mode) & 0o077:
            raise OSError("Unsafe runtime directory")
        try:
            marker = os.open("qsol-imc-desktop.revoked",
                             os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                             0o600, dir_fd=directory)
        except FileExistsError:
            return
        os.close(marker)
    finally:
        os.close(directory)
