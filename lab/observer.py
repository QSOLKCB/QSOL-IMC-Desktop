"""QID-000 • Synthetic build previews only. No desktop or model interfaces."""

from dataclasses import dataclass

STAGES = ("Compile", "Test", "Package", "Verify")


@dataclass(frozen=True, slots=True)
class Observation:
    session: int = 1
    source: str = "Terminal A"
    project: str = "Foundry"
    step: int = 0
    hidden: bool = False
    allowed: bool = True
    scratch: str = "excluded"


@dataclass(frozen=True, slots=True)
class Preview:
    source: str
    project: str
    stage: str
    batch: int
    status: str


class Observer:
    """Keep at most one projected result. Never cache a grant or the original event."""

    def __init__(self):
        self.clear()

    def clear(self):
        self._key = self._preview = None

    def observe(self, event: Observation) -> tuple[str, Preview | None]:
        if event.allowed is not True:
            self.clear()
            return "blocked", None

        project = "[hidden]" if event.hidden is not False else event.project
        key = (event.session, event.source, event.hidden, project, event.step)
        if key == self._key:
            return "reused", self._preview

        batch, index = divmod(event.step, len(STAGES))
        stage = STAGES[index]
        status = "Verified" if stage == "Verify" else "Running"
        preview = Preview(event.source, project, stage, batch + 1, status)
        self._key, self._preview = key, preview
        return "built", preview
