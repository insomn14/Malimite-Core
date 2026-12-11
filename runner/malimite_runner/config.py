"""Runner configuration from environment variables. Nothing secret is printed or logged."""
import os
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class Config:
    web_url: str                 # e.g. http://127.0.0.1:7070
    token: str                   # runner token from POST /api/v1/dynamic/runners/token
    label: str = "runner"
    api_key: str = ""            # the web service's API_KEY, if it has one
    adb: str = "adb"
    frida_server: str | None = None  # managed mode: a frida-server binary, or a directory of frida-server-<ver>-android-<arch>
    frida_port: int | None = None    # external mode: local port the operator forwarded to frida-server
    frida_server_port: int | None = None  # managed mode: device port the managed frida-server listens on (27042)
    java_bridge: str | None = None   # Frida 17: bundle built by runner/tools/build-java-bridge.sh
    adb_connect: list[str] = field(default_factory=list)  # e.g. ["192.168.0.111:5555"]
    serials: list[str] = field(default_factory=list)  # MALIMITE_SERIALS: the only adb devices used; empty = all
    workdir: Path = Path.home() / ".malimite-runner"
    heartbeat_s: float = 15.0
    mitmdump: str = "mitmdump"   # traffic capture (D2); not bundled
    traffic_mode: str = "proxy"  # "tunnel": all of the app's TCP through Malimite Agent's packet tunnel
    backend: str = "android"     # "agent": phones reached through the web's Malimite Agent bridge (AGENT_BRIDGE.md)

    @property
    def ws_url(self) -> str:
        base = self.web_url.rstrip("/")
        if base.startswith("https://"):
            base = "wss://" + base[len("https://"):]
        elif base.startswith("http://"):
            base = "ws://" + base[len("http://"):]
        return base + "/api/v1/dynamic/runners/connect"


def _port(raw: str, name: str = "MALIMITE_FRIDA_PORT") -> int | None:
    if not raw.strip():
        return None
    try:
        port = int(raw)
    except ValueError:
        raise SystemExit(f"{name} must be a port number, got {raw!r}")
    if not 1 <= port <= 65535:
        raise SystemExit(f"{name} is out of range")
    return port


def _traffic_mode(raw: str) -> str:
    mode = raw.strip().lower() or "proxy"
    if mode not in ("proxy", "tunnel"):
        raise SystemExit(f"MALIMITE_TRAFFIC_MODE must be proxy or tunnel, got {raw!r}")
    return mode


def _backend(raw: str) -> str:
    name = raw.strip().lower() or "android"
    if name not in ("android", "agent"):
        raise SystemExit(f"MALIMITE_BACKEND must be android or agent, got {raw!r}")
    return name


def from_env(env: dict[str, str] | None = None) -> Config:
    env = dict(os.environ if env is None else env)
    token = env.get("MALIMITE_RUNNER_TOKEN", "")
    if not token:
        raise SystemExit("MALIMITE_RUNNER_TOKEN is required (create one with POST /api/v1/dynamic/runners/token)")
    connect = [t.strip() for t in env.get("MALIMITE_ADB_CONNECT", "").split(",") if t.strip()]
    return Config(
        web_url=env.get("MALIMITE_WEB_URL", "http://127.0.0.1:7070"),
        token=token,
        label=env.get("MALIMITE_RUNNER_LABEL", "runner"),
        api_key=env.get("MALIMITE_API_KEY", ""),
        adb=env.get("MALIMITE_ADB", "adb"),
        frida_server=env.get("MALIMITE_FRIDA_SERVER") or None,
        frida_port=_port(env.get("MALIMITE_FRIDA_PORT", "")),
        frida_server_port=_port(env.get("MALIMITE_FRIDA_SERVER_PORT", ""), "MALIMITE_FRIDA_SERVER_PORT"),
        java_bridge=env.get("MALIMITE_JAVA_BRIDGE") or None,
        adb_connect=connect,
        serials=[t.strip() for t in env.get("MALIMITE_SERIALS", "").split(",") if t.strip()],
        workdir=Path(env.get("MALIMITE_RUNNER_WORKDIR", str(Path.home() / ".malimite-runner"))),
        mitmdump=env.get("MALIMITE_MITMDUMP", "mitmdump"),
        traffic_mode=_traffic_mode(env.get("MALIMITE_TRAFFIC_MODE", "")),
        backend=_backend(env.get("MALIMITE_BACKEND", "")),
    )
