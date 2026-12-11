"""Dynamic Analysis contracts, schema version 1: event envelope, probe manifest, status.

This module is the Python source of truth for the contract. The runner (runner/malimite_runner)
has its own stdlib validator that must accept and reject the same inputs; the cross-check test
in web/tests/test_dynamic_models.py runs both against runner/tests/fixtures/. The JSON Schemas in
docs/dynamic-analysis/schemas/ are generated from these models:

    python -m web.app.dynamic.models docs/dynamic-analysis/schemas

and a test fails when the committed files drift from the models.
"""
import json
import re
import sys
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, Strict, field_validator, model_validator

SCHEMA_VERSION = 1

KIND_NAMESPACES = frozenset({
    "crypto", "keystore", "keychain", "storage", "net", "webview", "ipc",
    "detect", "clipboard", "log", "biometric", "runtime", "runner",
})
_KIND_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$")
# Keys that carry secret material. With redacted=true the runner must replace their values with
# {len, sha256_8, preview_masked}, so a raw value under one of these keys is rejected here.
SENSITIVE_KEYS = frozenset({"key", "secret", "password", "token", "plaintext", "value"})
_PROBE_ID_RE = re.compile(r"^(android|ios)\.[a-z0-9][a-z0-9.-]*@\d+\.\d+\.\d+$")
_PROBE_NAME_RE = re.compile(r"^(android|ios)\.[a-z0-9][a-z0-9.-]*$")
_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
_SCRIPT_RE = re.compile(r"^[a-z0-9][a-z0-9-]*\.js$")

Severity = Literal["INFO", "LOW", "MEDIUM", "HIGH"]
Source = Literal["frida", "mitm", "logcat", "fsdiff", "ui", "runner"]
Platform = Literal["android", "ios"]


def validate_kind(kind: str) -> str:
    """Event kinds are namespace.dot names from the v1 catalog (PROTOCOL.md, section 3)."""
    if not _KIND_RE.match(kind) or kind.split(".", 1)[0] not in KIND_NAMESPACES:
        raise ValueError(f"unknown event kind: {kind!r}")
    return kind


class EventEnvelope(BaseModel):
    """One event from a runner: the only shape that crosses the runner-web boundary."""
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1]
    session_id: str = Field(min_length=1, max_length=64)
    seq: Annotated[int, Strict(), Field(ge=0)]
    ts_ms: Annotated[int, Strict(), Field(ge=0)]
    source: Source
    kind: str
    probe_id: str | None = None
    thread: str | None = None
    stack: list[str] = Field(default_factory=list, max_length=64)
    data: dict[str, Any] = Field(default_factory=dict)
    severity_hint: Severity | None = None
    redacted: bool = True

    @field_validator("schema_version", mode="before")
    @classmethod
    def _version_not_bool(cls, v: Any) -> Any:
        if isinstance(v, bool):  # True == 1 in Python; the wire format must say 1
            raise ValueError("schema_version must be the integer 1")
        return v

    @field_validator("kind")
    @classmethod
    def _kind_known(cls, v: str) -> str:
        return validate_kind(v)

    @field_validator("probe_id")
    @classmethod
    def _probe_id_pinned(cls, v: str | None) -> str | None:
        if v is not None and not _PROBE_ID_RE.match(v):
            raise ValueError("probe_id must be <platform.name>@<semver>")
        return v

    @model_validator(mode="after")
    def _secrets_redacted(self) -> "EventEnvelope":
        if self.redacted:
            leaked = sorted(k for k in self.data if k.lower() in SENSITIVE_KEYS)
            if leaked:
                raise ValueError(f"sensitive keys must be redacted before leaving the runner: {leaked}")
        return self


class ProbeParam(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["bool", "int", "str"]
    default: bool | int | str


class ProbeTests(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rules: list[str] = Field(default_factory=list)
    assessment_controls: list[str] = Field(default_factory=list)


class VerdictRule(BaseModel):
    """Declarative verdict condition. Interpreted by correlate.py in D3; no free code here."""
    model_config = ConfigDict(extra="forbid")

    when: dict[str, Any] = Field(min_length=1)
    rule: str
    result: Literal["CONFIRMED", "REFUTED", "NOT_REPRODUCED", "INCONCLUSIVE"]
    confidence: Literal["HIGH", "MEDIUM", "LOW"]
    # Severity of the DYN- finding a CONFIRMED verdict creates. Absent: the confidence decides.
    severity: Severity | None = None  # the shared alias: two Literals with the same members share one cached type


class ProbeManifest(BaseModel):
    """Manifest of one probe (PLAN.md 4.1). The YAML loader arrives with D1; the shape is fixed now."""
    model_config = ConfigDict(extra="forbid")

    id: str
    version: str
    platform: Platform
    title: str = Field(min_length=1, max_length=120)
    category: str = Field(min_length=1)
    phase: str = Field(min_length=1)
    intrusiveness: Literal["passive", "active", "bypass"]
    tests: ProbeTests
    script: str
    params: dict[str, ProbeParam] = Field(default_factory=dict)
    emits: list[str] = Field(min_length=1)
    verdict: list[VerdictRule] = Field(default_factory=list)
    requires: dict[str, str] = Field(default_factory=dict)

    @field_validator("id")
    @classmethod
    def _id_shape(cls, v: str) -> str:
        if not _PROBE_NAME_RE.match(v):
            raise ValueError("probe id must look like android.<area>.<name>")
        return v

    @field_validator("version")
    @classmethod
    def _version_shape(cls, v: str) -> str:
        if not _SEMVER_RE.match(v):
            raise ValueError("probe version must be MAJOR.MINOR.PATCH")
        return v

    @field_validator("script")
    @classmethod
    def _script_shape(cls, v: str) -> str:
        if not _SCRIPT_RE.match(v):
            raise ValueError("script must be a bare file name ending in .js (no directories)")
        return v

    @field_validator("emits")
    @classmethod
    def _emits_known(cls, v: list[str]) -> list[str]:
        for kind in v:
            validate_kind(kind)
        return v

    @model_validator(mode="after")
    def _consistent(self) -> "ProbeManifest":
        if not self.id.startswith(self.platform + "."):
            raise ValueError("probe id prefix must match its platform")
        for rule in self.verdict:
            if rule.rule not in self.tests.rules:
                raise ValueError(f"verdict rule {rule.rule!r} is not listed in tests.rules")
        return self


class RunnerInfo(BaseModel):
    """Placeholder entry; populated when runners connect (D1)."""
    model_config = ConfigDict(extra="allow")


class DeviceInfo(BaseModel):
    """Placeholder entry; populated from runner health reports (D1)."""
    model_config = ConfigDict(extra="allow")


class DynamicStatus(BaseModel):
    enabled: bool
    runners: list[RunnerInfo] = Field(default_factory=list)
    devices: list[DeviceInfo] = Field(default_factory=list)


def write_json_schemas(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    for name, model in (("event-v1.schema.json", EventEnvelope),
                        ("probe-manifest-v1.schema.json", ProbeManifest)):
        (out_dir / name).write_text(json.dumps(model.model_json_schema(), indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    write_json_schemas(Path(sys.argv[1]))


# ── REST request and response models (API, not the runner contract) ──────────

class ConsentIn(BaseModel):
    """Recorded with every session. The web service refuses to start a session without it."""
    model_config = ConfigDict(extra="forbid")

    accepted: bool
    statement_version: str = Field(min_length=1, max_length=32)
    scope_note: str = Field(default="", max_length=500)


class ProbeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=120)
    params: dict[str, bool | int | str] = Field(default_factory=dict)


class SessionOptions(BaseModel):
    """Per-session switches. Traffic capture routes ALL of the device's HTTP(S) traffic through the
    runner's proxy, so it is opt-in and its own line in the consent text."""
    model_config = ConfigDict(extra="forbid")

    capture_traffic: bool = False
    capture_logcat: bool = False
    capture_fsdiff: bool = False
    capture_screenshots: bool = False
    capture_raw_secrets: bool = False
    system_ca: bool = False   # install the proxy CA as a system CA (rootable emulator only)
    # Malimite Agent on the device: "proxy" routes the app through the system proxy setting, "tunnel" sends all of its
    # TCP through the agent's packet tunnel. None leaves it to the runner (MALIMITE_TRAFFIC_MODE).
    traffic_mode: Literal["proxy", "tunnel"] | None = None
    # Uninstall the scan's package first when the phone has it signed with another key (INSTALL_FAILED_UPDATE_
    # INCOMPATIBLE). Deletes that app's data on the device, so it is off unless asked for and kept in the consent.
    reinstall: Annotated[bool, Strict()] = False
    # Skip APK install when the package is already present on the device (attach cleanly to the existing app).
    skip_if_installed: Annotated[bool, Strict()] = True


class SessionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    device_id: str = Field(min_length=1, max_length=200)
    # guided: the console shows a checklist, one step per rule the probes cover. NOT_REPRODUCED needs a ticked
    # step AND an event from a probe covering the rule (ADR-013). 'automated' starts with AI driver handoff.
    mode: Literal["manual", "guided", "automated"] = "manual"
    package: str | None = Field(default=None, max_length=200)
    probes: list[ProbeRequest] = Field(min_length=1, max_length=12)
    options: SessionOptions = Field(default_factory=SessionOptions)
    consent: ConsentIn
    # A bypass probe (intrusiveness=bypass, e.g. net-pinning-bypass) disables a security control the app relies on.
    # The plan requires a second confirmation on top of the consent gate: the request must set this, the consent
    # record keeps it, and the runner refuses the bypass probe unless the start command carries it (PLAN.md 9, 11).
    confirm_bypass: bool = False


class SessionProbesUpdate(BaseModel):
    """Replace the active session's probe set mid-session and ask the runner to reload Frida."""
    model_config = ConfigDict(extra="forbid")

    probes: list[ProbeRequest] = Field(min_length=1, max_length=64)
    confirm_bypass: bool = False


class AgentModeIn(BaseModel):
    """The permission mode the AI Assistant runs in for this session (PLAN.md 7.1).

    `bypass` additionally needs `acknowledge: true` — the analyst confirming, in the danger dialog,
    that device actions inside the scope lock will run without asking each time. The server still
    refuses it off a lab device or once the session is no longer live, and the safety floor is
    unchanged in every mode.
    """
    model_config = ConfigDict(extra="forbid")

    mode: Literal["plan", "ask", "accept", "bypass"]
    acknowledge: bool = False


class DraftDecisionIn(BaseModel):
    """A human approves a probe draft into the user catalog, or rejects it. Nothing else can."""
    model_config = ConfigDict(extra="forbid")

    approve: Annotated[bool, Strict()]


class ChecklistTick(BaseModel):
    """The tester says they exercised the feature behind one rule. A tick alone never establishes coverage."""
    model_config = ConfigDict(extra="forbid")

    done: Annotated[bool, Strict()]


# The first character is upper case; later ones may not be: the catalogs have rules like MASTG-TEST-0324b.
_RULE_ID_RE = re.compile(r"^[A-Z][A-Za-z0-9-]{2,63}$")
OverrideVerdict = Literal["CONFIRMED", "REFUTED", "NOT_REPRODUCED", "INCONCLUSIVE"]


class VerdictOverrideIn(BaseModel):
    """A reviewer sets (verdict) or clears (verdict null) the dynamic verdict of one rule. Triage is not touched."""
    model_config = ConfigDict(extra="forbid")

    rule_id: str
    verdict: OverrideVerdict | None
    reason: str = Field(min_length=10, max_length=500)

    @field_validator("rule_id")
    @classmethod
    def _rule_shape(cls, v: str) -> str:
        return validate_rule_id(v)

    @field_validator("reason", mode="before")
    @classmethod
    def _reason_trimmed(cls, v: Any) -> Any:
        if isinstance(v, str):
            v = v.strip()
            # Typed by a reviewer, then shown in the UI, the report and SARIF: line breaks yes, control codes no.
            if any(ord(c) < 32 and c not in "\n\t" or ord(c) == 127 for c in v):
                raise ValueError("reason must not contain control characters")
        return v


class EvidenceIn(BaseModel):
    """A reviewer marks one captured flow as evidence for a rule, with an optional note. Never changes a verdict."""
    model_config = ConfigDict(extra="forbid")

    rule_id: str
    flow_id: str = Field(min_length=1, max_length=128)
    session_id: str = Field(min_length=1, max_length=64)
    note: str = Field(default="", max_length=500)

    @field_validator("rule_id")
    @classmethod
    def _rule_shape(cls, v: str) -> str:
        return validate_rule_id(v)

    @field_validator("note", mode="before")
    @classmethod
    def _note_trimmed(cls, v: Any) -> Any:
        if isinstance(v, str):
            v = v.strip()
            # Shown in the UI, the history and dynamic_summary.json: line breaks yes, control codes no.
            if any(ord(c) < 32 and c not in "\n\t" or ord(c) == 127 for c in v):
                raise ValueError("note must not contain control characters")
        return v


def validate_rule_id(v: str) -> str:
    """The static rule id; a DYN- prefix (the dynamic finding's own id) is stripped."""
    v = v.removeprefix("DYN-")
    if not _RULE_ID_RE.match(v):
        raise ValueError("rule_id must look like MASTG-TEST-0232")
    return v


class RunnerTokenIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: str = Field(min_length=1, max_length=80)


class RunnerTokenOut(BaseModel):
    runner_id: str
    label: str
    token: str  # shown once; only its SHA-256 is stored


class FridaPromptIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(default="A Malimite session needs a frida-server on this phone.", max_length=200)


class AgentPairingIn(BaseModel):
    """Server URLs the app should try, in order (the page's own origin first)."""
    model_config = ConfigDict(extra="forbid")

    urls: list[Annotated[str, Field(max_length=200, pattern=r"^https?://[^\s/?#]+$")]] = Field(min_length=1, max_length=4)


class AgentDevice(BaseModel):
    model_config = ConfigDict(extra="ignore")  # a newer app may report more; only these are kept

    model: str = Field(default="", max_length=80)
    android: str = Field(default="", max_length=20)
    sdk: int = 0
    abi: str = Field(default="", max_length=32)
    agent_version: str = Field(default="", max_length=32)


class AgentPairIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=1, max_length=64)
    device: AgentDevice = Field(default_factory=AgentDevice)


class AgentVpn(BaseModel):
    model_config = ConfigDict(extra="ignore")

    active: bool = False
    package: str | None = Field(default=None, max_length=200)
    proxy: str | None = Field(default=None, max_length=80)
    mode: Literal["proxy", "tunnel"] | None = None
    error: str | None = Field(default=None, max_length=300)


class AgentFrida(BaseModel):
    """The frida-server the agent holds: downloaded from a release, or bundled in the APK."""
    model_config = ConfigDict(extra="ignore")

    version: str = Field(default="", max_length=20)
    abi: str = Field(default="", max_length=32)
    source: str = Field(default="", max_length=60)
    port: int = Field(default=27042, ge=1, le=65535)
    downloaded: bool = False
    running: bool = False
    error: str | None = Field(default=None, max_length=300)


class AgentCa(BaseModel):
    model_config = ConfigDict(extra="ignore")

    present: bool = False
    trust: Literal["system", "user"] | None = None


class AgentStatusIn(BaseModel):
    """The app's heartbeat. Its pairing block is ignored: the token already says which agent this is."""
    model_config = ConfigDict(extra="ignore")

    vpn: AgentVpn = Field(default_factory=AgentVpn)
    ca: AgentCa = Field(default_factory=AgentCa)
    frida: AgentFrida | None = None
    modes: list[Literal["proxy", "tunnel"]] = Field(default_factory=lambda: ["proxy"], max_length=4)
    agent_version: str = Field(default="", max_length=32)


class DeviceOut(BaseModel):
    device_id: str
    runner_id: str
    runner_label: str
    platform: Literal["android", "ios"]
    label: str
    serial: str
    allowlist: bool = False
    busy_session_id: str | None = None
    # Preflight info from the runner's hello (PROTOCOL.md section 4). None when the runner did not report it
    # (an older runner); a string field may also be "unknown" when the runner could not find out.
    adb_ok: bool | None = None
    android_version: str | None = None
    sdk: str | None = None
    abi: str | None = None
    root: str | None = None                 # adb | su | none | unknown
    frida_server: str | None = None         # running version, none, or unknown
    frida_client: str | None = None         # the pool client the runner would use, or none
    frida_match: bool | None = None         # a matching client is available or installable
    frida_client_status: Literal["available", "installable", "missing", "no_server"] | None = None
    frida_server_binary: str | None = None  # managed mode: the binary the runner would push
    frida_server_binary_error: str | None = None
    agent_version: str | None = None        # Malimite Agent installed on the device, or None
    agent_modes: list[str] | None = None    # capture modes it supports: proxy, tunnel
    agent_status_verified: bool | None = None  # False: read from logcat (an agent without the status provider)
    # What keeps other apps on the device off frida-server's port (PROTOCOL.md section 4).
    frida_guard: Literal["token+iptables", "token", "iptables", "none"] | None = None
    frida_guard_reason: str | None = None


class DeviceAllowlistIn(BaseModel):
    allowed: bool
    reason: str = Field(default="manual", max_length=120)


class DeviceAllowlistOut(BaseModel):
    device_id: str
    serial: str
    allowed: bool
    updated_at: int | None = None
    actor: str | None = None


class ProbeOut(BaseModel):
    id: str
    version: str
    platform: Platform
    title: str
    category: str
    phase: str
    intrusiveness: Literal["passive", "active", "bypass"]
    rules: list[str]
    assessment_controls: list[str]
    emits: list[str]
    params: dict[str, ProbeParam]
    sha256: str
    origin: Literal["builtin", "ai"] = "builtin"
    scan_id: str | None = None
    package: str | None = None
    app_name: str | None = None


class SessionOut(BaseModel):
    session_id: str
    scan_id: str
    runner_id: str | None
    device_id: str | None
    device_label: str | None
    platform: str
    state: str
    mode: str
    package: str | None
    probes: list[dict[str, Any]]
    created_at: int | None
    started_at: int | None
    finished_at: int | None
    error: str | None
    event_count: int = 0
    checklist: dict[str, int] = Field(default_factory=dict)  # rule_id -> unix time of the tick (guided only)


class RepeaterRequestIn(BaseModel):
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] = "GET"
    url: str = Field(..., min_length=1, max_length=4096)
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = Field(default=None, max_length=256_000)
    follow_redirects: bool = False
    timeout_s: float = Field(default=15.0, ge=1.0, le=30.0)


class RepeaterResponseOut(BaseModel):
    ok: bool
    method: str
    url: str
    status: int | None = None
    reason: str | None = None
    elapsed_ms: int = 0
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None
    binary: bool = False
    size: int = 0
    truncated: bool = False
    error: str | None = None
