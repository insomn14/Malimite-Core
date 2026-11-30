"""malimite-runner: host-side agent for Dynamic Analysis (docs/dynamic-analysis/PROTOCOL.md).

D0 contains only the event contract (events.py), the backend interface, and FakeBackend, which
replays recorded events for tests. Frida, adb and mitmproxy backends arrive in D1 and D2.
"""

__version__ = "0.0.0"
