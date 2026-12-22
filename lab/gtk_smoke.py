"""Optional widget smoke test. Run with GTK4 under an isolated display."""

import unittest
from unittest.mock import patch

from desktop import Desktop, Gtk


class WindowTest(unittest.TestCase):
    def test_window(self):
        app = Gtk.Application()
        self.assertTrue(app.register(None))
        window = Desktop(app)
        self.addCleanup(window.destroy)
        window.present()
        with patch("desktop.request_stop") as signal:
            window.stack.set_visible_child_name("authority")
            window.stop_button.emit("clicked")
            signal.assert_called_once_with()
            self.assertIn("requested", window.stop_status.get_text())
            signal.side_effect = OSError
            window.stop_button.emit("clicked")
            self.assertIn("failed", window.stop_status.get_text())
        window.stack.set_visible_child_name("observer")
        self.assertIn("Foundry", window.output.get_text())
        window.buttons["privacy"].emit("clicked")
        self.assertNotIn("Foundry", window.output.get_text())
        window.buttons["access"].emit("clicked")
        self.assertFalse(window.buttons["advance"].get_sensitive())
        self.assertIn("cleared", window.output.get_text())
        window.stack.set_visible_child_name("replay")
        window.run_button.emit("clicked")
        self.assertIn("Verified 1,000", window.result.get_text())
        self.assertIn("Trace SHA-256", window.digest.get_text())
        self.assertFalse(window.buttons["advance"].get_sensitive())
        with patch("desktop.verified_replay", side_effect=ValueError("fixture mismatch")):
            window.run_button.emit("clicked")
        self.assertIn("failed", window.result.get_text())
        self.assertEqual(window.digest.get_text(), "")


if __name__ == "__main__":
    unittest.main()
