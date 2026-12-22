"""State transitions for the offline lab window. No GTK dependency."""

from dataclasses import replace

from observer import Observation, Observer


class Session:
    def __init__(self):
        self.event = Observation()
        self.observer = Observer()

    def update(self, action):
        e = self.event
        if action == "access":
            self.event = replace(e, allowed=not e.allowed, session=e.session + int(not e.allowed))
        elif e.allowed:
            if action == "privacy":
                self.event = replace(e, hidden=not e.hidden)
            elif action == "source":
                other = "Terminal B" if e.source == "Terminal A" else "Terminal A"
                self.event = replace(e, source=other)
            elif action == "advance":
                self.event = replace(e, step=e.step + 1)
            elif action != "repeat":
                raise ValueError("Unknown simulation control")
        return self.observer.observe(self.event)
