import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from stop import request_stop


class StopTests(unittest.TestCase):
    def test_latch_is_idempotent_and_never_clears(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            marker = directory / "qsol-imc-desktop.revoked"
            real_open = os.open

            def substitute(path, flags, *args, **kwargs):
                if flags & os.O_DIRECTORY:
                    self.assertTrue(flags & os.O_NOFOLLOW)
                    path = directory
                return real_open(path, flags, *args, **kwargs)

            with patch.dict(os.environ, {"XDG_RUNTIME_DIR": f"/run/user/{os.getuid()}"}), \
                    patch("stop.os.open", side_effect=substitute):
                request_stop()
                self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
                marker.write_bytes(b"existing")
                request_stop()
                self.assertEqual(marker.read_bytes(), b"existing")
                directory.chmod(0o755)
                with self.assertRaises(OSError):
                    request_stop()

    def test_reject_alternate_runtime(self):
        with patch.dict(os.environ, {"XDG_RUNTIME_DIR": "/tmp"}):
            with self.assertRaises(OSError):
                request_stop()
