"""FakeBackend: replays recorded envelopes from a JSON Lines file. Used by the contract tests and
by the web tests that need a runner without a device."""
import json
from pathlib import Path
from typing import Iterator

from ..events import InvalidEvent, validate_event
from .base import Backend


class FakeBackend(Backend):
    def __init__(self, fixture: Path):
        self._fixture = Path(fixture)

    def list_devices(self) -> list[dict]:
        return [{"device_id": "fake-0", "label": "Fake device", "platform": "android"}]

    def events(self, session_id: str) -> Iterator[dict]:
        last_seq = -1
        for lineno, line in enumerate(self._fixture.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                ev = validate_event(json.loads(line))
            except (json.JSONDecodeError, InvalidEvent) as exc:
                raise InvalidEvent(f"{self._fixture.name} line {lineno}: {exc}") from exc
            if ev["seq"] <= last_seq:
                raise InvalidEvent(f"{self._fixture.name} line {lineno}: seq {ev['seq']} is not increasing")
            last_seq = ev["seq"]
            yield {**ev, "session_id": session_id}
