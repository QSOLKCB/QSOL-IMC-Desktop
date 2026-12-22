"""Synthetic lab and separate stop-only control for QID-001."""

import sys

try:
    import gi
    gi.require_version("Gtk", "4.0")
    from gi.repository import Gtk
except (ImportError, ValueError):
    sys.exit("GTK4 is required. See README.md and run /usr/bin/python3 lab/desktop.py")

from replay import benchmark, verified_replay, workload
from session import Session
from stop import request_stop


def column(spacing=12):
    return Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=spacing)


def label(text, style=None):
    widget = Gtk.Label(label=text, xalign=0, wrap=True)
    if style:
        widget.add_css_class(style)
    return widget


class Desktop(Gtk.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title="QSOL-IMC Desktop",
                         default_width=720, default_height=590)
        self.session = Session()
        self.stack = Gtk.Stack(transition_type=Gtk.StackTransitionType.CROSSFADE)
        self.stack.add_titled(self.observer_page(), "observer", "Observer")
        self.stack.add_titled(self.replay_page(), "replay", "Replay")
        self.stack.add_titled(self.authority_page(), "authority", "Authority")
        header = Gtk.HeaderBar()
        header.set_title_widget(Gtk.StackSwitcher(stack=self.stack))
        self.set_titlebar(header)

        content = column(18)
        for side in ("top", "bottom", "start", "end"):
            getattr(content, "set_margin_" + side)(24)
        content.append(label("QSOL-IMC DESKTOP    /    QID-001    ·    THE AUTHORITY", "dim-label"))
        content.append(self.stack)
        content.append(Gtk.Separator())
        content.append(label("Observer and Replay use synthetic data. Authority sends a real stop request.",
                             "dim-label"))
        scroll = Gtk.ScrolledWindow()
        scroll.set_child(content)
        self.set_child(scroll)
        self.refresh(None, "repeat")

    def authority_page(self):
        page = column()
        page.append(label("Stop live activity", "title-1"))
        page.append(label("This control affects the Rust runtime for your Linux login. "
                          "It cancels active work and blocks new actions. It cannot undo "
                          "an action that has already reached another application."))
        self.stop_button = Gtk.Button(label="Revoke live authority", halign=Gtk.Align.START)
        self.stop_button.add_css_class("destructive-action")
        self.stop_button.connect("clicked", self.revoke_live)
        page.append(self.stop_button)
        self.stop_status = label("No request sent from this window.")
        page.append(self.stop_status)
        page.append(label("After the worker exits, use qsol-chatgpt resume in a terminal. "
                          "Starting a new simulation cannot restore live authority.", "dim-label"))
        return page

    def revoke_live(self, _button):
        try:
            request_stop()
        except OSError:
            self.stop_status.set_text("Stop request failed. Check your Linux login session.")
        else:
            self.stop_status.set_text("Stop requested. Check the CLI receipt for the outcome.")

    def observer_page(self):
        page = column()
        page.append(label("The Quiet Observer", "title-1"))
        page.append(label("Change the source or hide the project, then repeat the observation."))
        self.output = label("", "monospace")
        self.output.set_size_request(-1, 125)
        frame = Gtk.Frame()
        self.output.set_margin_start(18)
        frame.set_child(self.output)
        page.append(frame)
        self.feedback = label("")
        page.append(self.feedback)
        controls = Gtk.Grid(column_spacing=10, row_spacing=10, column_homogeneous=True)
        page.append(controls)
        self.buttons = {}
        for index, (key, text) in enumerate((
            ("repeat", "Repeat observation"), ("advance", "Advance build"),
            ("source", "Switch source"), ("privacy", "Hide project"),
            ("access", "Revoke simulated access"),
        )):
            button = Gtk.Button(label=text, hexpand=True)
            button.connect("clicked", self.refresh, key)
            self.buttons[key] = button
            controls.attach(button, index % 2, index // 2, 2 if key == "access" else 1, 1)
        self.buttons["advance"].add_css_class("suggested-action")
        return page

    def refresh(self, _button, action):
        state, row = self.session.update(action)
        event = self.session.event
        if row is None:
            self.output.set_text("Access revoked\nPreview cleared")
        else:
            self.output.set_text(
                f"Source    {row.source}\nProject   {row.project}\nStage     {row.stage}"
                f"\nBatch     {row.batch:03}\nStatus    {row.status}"
            )
        self.feedback.set_text(f"Session {event.session}   ·   Preview {state}")
        for key, button in self.buttons.items():
            button.set_sensitive(event.allowed or key == "access")
        self.buttons["privacy"].set_label("Show project" if event.hidden else "Hide project")
        access = self.buttons["access"]
        if event.allowed:
            access.set_label("Revoke simulated access")
            access.add_css_class("destructive-action")
        else:
            access.set_label("Start new simulation")
            access.remove_css_class("destructive-action")

    def replay_page(self):
        page = column()
        page.append(label("1,000 observations", "title-1"))
        page.append(label("Compare each preview with a fresh calculation in a separate simulation."))
        self.run_button = Gtk.Button(label="Run replay and benchmark", halign=Gtk.Align.START)
        self.run_button.add_css_class("suggested-action")
        self.run_button.connect("clicked", self.run_replay)
        page.append(self.run_button)
        self.result = label("Ready to run")
        self.result.set_selectable(True)
        page.append(self.result)
        self.digest = label("", "monospace")
        self.digest.set_selectable(True)
        page.append(self.digest)
        page.append(label("Medians cover 11 paired runs of the text workload. "
                          "The memory peak includes the entire GUI process.", "dim-label"))
        return page

    def run_replay(self, _button):
        self.digest.set_text("")
        self.result.set_text("Replay incomplete")
        try:
            events = tuple(workload())
            result = verified_replay(events)
            stats = benchmark(events, 11)
        except (OSError, ValueError) as error:
            self.result.set_text(f"Verification failed. {error}")
            return
        times = stats["median_pass_ns"]
        peak = stats["peak_process_rss_kib"]
        self.result.set_text(
            f"Verified {result['observations']:,} observations\n\n"
            f"{result['built']} built   ·   {result['reused']} reused   ·   {result['blocked']} blocked\n"
            f"{result['stale_control']} stale previews in the content-only comparison\n\n"
            f"Fresh {times['fresh']/1e6:.3f} ms   ·   Cached {times['cached']/1e6:.3f} ms"
            + (f"   ·   Peak {peak/1024:.1f} MiB" if peak is not None else "")
        )
        digest = result["trace_sha256"]
        self.digest.set_text(f"Trace SHA-256\n{digest[:32]}\n{digest[32:]}")


def activate(app):
    window = app.get_active_window() or Desktop(app)
    window.present()


if __name__ == "__main__":
    application = Gtk.Application(application_id="com.qsolimc.Desktop.Lab")
    application.connect("activate", activate)
    raise SystemExit(application.run(sys.argv))
