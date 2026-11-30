"""Event envelope v1: validation on the runner side (stdlib only, no pydantic).

Must accept and reject exactly what web/app/dynamic/models.py EventEnvelope accepts and rejects.
runner/tests and web/tests/test_dynamic_models.py run the same fixtures through both.
"""
import re
from typing import Any

SCHEMA_VERSION = 1
KIND_NAMESPACES = frozenset({
    "crypto", "keystore", "keychain", "storage", "net", "webview", "ipc",
    "detect", "clipboard", "log", "biometric", "runtime", "runner",
})
SOURCES = frozenset({"frida", "mitm", "logcat", "fsdiff", "ui", "runner"})
SEVERITIES = frozenset({"INFO", "LOW", "MEDIUM", "HIGH"})
SENSITIVE_KEYS = frozenset({"key", "secret", "password", "token", "plaintext", "value"})

_FIELDS = frozenset({
    "schema_version", "session_id", "seq", "ts_ms", "source", "kind", "probe_id",
    "thread", "stack", "data", "severity_hint", "redacted",
})
_REQUIRED = frozenset({"schema_version", "session_id", "seq", "ts_ms", "source", "kind"})
_KIND_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$")
_PROBE_ID_RE = re.compile(r"^(android|ios)\.[a-z0-9][a-z0-9.-]*@\d+\.\d+\.\d+$")


class InvalidEvent(ValueError):
    """The event does not satisfy envelope v1. The message names the first failing field."""


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def validate_event(ev: Any) -> dict:
    """Return the event with defaults filled in, or raise InvalidEvent."""
    if not isinstance(ev, dict):
        raise InvalidEvent("event must be a JSON object")
    unknown = sorted(set(ev) - _FIELDS)
    if unknown:
        raise InvalidEvent(f"unknown fields: {unknown}")
    missing = sorted(_REQUIRED - set(ev))
    if missing:
        raise InvalidEvent(f"missing fields: {missing}")

    out = dict(ev)
    out.setdefault("probe_id", None)
    out.setdefault("thread", None)
    out.setdefault("stack", [])
    out.setdefault("data", {})
    out.setdefault("severity_hint", None)
    out.setdefault("redacted", True)

    if ev["schema_version"] != SCHEMA_VERSION or not _is_int(ev["schema_version"]):
        raise InvalidEvent("schema_version must be 1")
    sid = ev["session_id"]
    if not isinstance(sid, str) or not 1 <= len(sid) <= 64:
        raise InvalidEvent("session_id must be a string of 1..64 characters")
    if not _is_int(ev["seq"]) or ev["seq"] < 0:
        raise InvalidEvent("seq must be an integer >= 0")
    if not _is_int(ev["ts_ms"]) or ev["ts_ms"] < 0:
        raise InvalidEvent("ts_ms must be an integer >= 0")
    if ev["source"] not in SOURCES:
        raise InvalidEvent(f"unknown source: {ev['source']!r}")
    kind = ev["kind"]
    if not isinstance(kind, str) or not _KIND_RE.match(kind) or kind.split(".", 1)[0] not in KIND_NAMESPACES:
        raise InvalidEvent(f"unknown event kind: {kind!r}")
    if out["probe_id"] is not None and (not isinstance(out["probe_id"], str) or not _PROBE_ID_RE.match(out["probe_id"])):
        raise InvalidEvent("probe_id must be <platform.name>@<semver>")
    if out["thread"] is not None and not isinstance(out["thread"], str):
        raise InvalidEvent("thread must be a string or null")
    stack = out["stack"]
    if not isinstance(stack, list) or len(stack) > 64 or not all(isinstance(s, str) for s in stack):
        raise InvalidEvent("stack must be a list of at most 64 strings")
    if not isinstance(out["data"], dict):
        raise InvalidEvent("data must be an object")
    if out["severity_hint"] is not None and out["severity_hint"] not in SEVERITIES:
        raise InvalidEvent(f"unknown severity_hint: {out['severity_hint']!r}")
    if not isinstance(out["redacted"], bool):
        raise InvalidEvent("redacted must be a boolean")
    if out["redacted"]:
        leaked = sorted(k for k in out["data"] if k.lower() in SENSITIVE_KEYS)
        if leaked:
            raise InvalidEvent(f"sensitive keys must be redacted before leaving the runner: {leaked}")
    return out
