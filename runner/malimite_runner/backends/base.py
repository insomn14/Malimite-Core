"""Interface every device backend implements. D1 adds the adb/Frida backend; D2 adds mitmproxy."""
from abc import ABC, abstractmethod
from typing import Iterator


class Backend(ABC):
    @abstractmethod
    def list_devices(self) -> list[dict]:
        """Devices this backend can see, as {device_id, label, platform}."""

    @abstractmethod
    def events(self, session_id: str) -> Iterator[dict]:
        """Validated event envelopes for one session, in seq order."""
