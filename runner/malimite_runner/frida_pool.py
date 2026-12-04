"""Frida client pool: one Python venv per Frida version, so each session uses the client that matches the device's
frida-server (official 16.x/17.x, Florida, strongR...). The runner process itself never imports frida; the session's
frida_worker.py runs with the pool entry's Python.

Layout: $MALIMITE_FRIDA_CLIENTS (default ~/.cache/malimite/frida-clients)/<version>/bin/python. An entry may be a
symlink to an existing venv. MALIMITE_FRIDA_MATCH=exact (default) or major (newest pool client with the server's major
version, when there is no exact one). MALIMITE_FRIDA_AUTO_INSTALL=1 (default) installs a missing exact version:
frida==<version>, wheels only, from PyPI, into a new venv.
"""
import fcntl
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable

log = logging.getLogger("malimite_runner")

# ASCII digits only, whole string: \d would take other scripts' digits and $ a trailing newline, and the version
# becomes a directory name and a pip argument.
VERSION_RE = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){2}")
NEGATIVE_TTL = 60.0  # a broken pool entry (e.g. a venv still being built) is checked again after this
PYPI = "https://pypi.org/simple"
INSTALL_TIMEOUT = 900.0
_lock = threading.Lock()
_checked: dict[str, tuple[str | None, float]] = {}  # python path -> (frida version it imports or None, checked at)


def pool_dir() -> Path:
    return Path(os.environ.get("MALIMITE_FRIDA_CLIENTS") or Path.home() / ".cache" / "malimite" / "frida-clients")


def auto_install() -> bool:
    return os.environ.get("MALIMITE_FRIDA_AUTO_INSTALL", "1").strip() != "0"


def match_mode() -> str:
    return "major" if os.environ.get("MALIMITE_FRIDA_MATCH", "").strip().lower() == "major" else "exact"


def _key(version: str) -> tuple[int, ...]:
    return tuple(int(x) for x in version.split("."))


def _frida_version(python: Path) -> str | None:
    try:
        proc = subprocess.run([str(python), "-I", "-c", "import frida;print(frida.__version__)"],
                              capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    out = proc.stdout.strip()
    return out if proc.returncode == 0 and VERSION_RE.fullmatch(out) else None


def available() -> dict[str, str]:
    """{version: python} for every pool entry whose Python imports that exact frida version."""
    root = pool_dir()
    found: dict[str, str] = {}
    if not root.is_dir():
        return found
    for entry in root.iterdir():
        python = entry / "bin" / "python"
        if not VERSION_RE.fullmatch(entry.name) or not python.exists():
            continue
        with _lock:
            cached = _checked.get(str(python))
        if cached is None or (cached[0] is None and time.monotonic() - cached[1] > NEGATIVE_TTL):
            version = _frida_version(python)  # outside the lock: it starts a Python, which can take seconds
            with _lock:
                _checked[str(python)] = (version, time.monotonic())
            if version != entry.name:
                log.warning("Frida client pool entry %s is skipped: its Python imports frida %s", entry,
                            version or "nothing")
        else:
            version = cached[0]
        if version == entry.name:
            found[version] = str(python)
    return found


def resolve(server: str) -> tuple[str, str, str] | None:
    """(client version, python, "exact" | "major") for a frida-server version, or None."""
    server = (server or "").strip()
    have = available()
    if server in have:
        return server, have[server], "exact"
    if match_mode() == "major" and VERSION_RE.fullmatch(server or ""):
        same = sorted((v for v in have if v.split(".")[0] == server.split(".")[0]), key=_key)
        if same:
            return same[-1], have[same[-1]], "major"
    return None


def client_info(server: str | None) -> dict[str, Any]:
    """The preflight fields for a device whose frida-server is `server` ("none"/None: no frida-server,
    "unknown": one runs but its version could not be read)."""
    server = (server or "").strip()
    if not server or server == "none":
        return {"frida_client": "none", "frida_match": None, "frida_client_status": "no_server"}
    found = resolve(server)
    if found:
        return {"frida_client": found[0], "frida_match": True, "frida_client_status": "available"}
    if not VERSION_RE.fullmatch(server):
        # Not readable yet (no root before prepare, probe cut short): don't block the session for it; ensure()
        # fails at start with what to do if it is still unreadable then.
        return {"frida_client": "none", "frida_match": None, "frida_client_status": None}
    if auto_install():
        return {"frida_client": server, "frida_match": True, "frida_client_status": "installable"}
    return {"frida_client": "none", "frida_match": False if VERSION_RE.fullmatch(server) else None,
            "frida_client_status": "missing"}


def missing_reason(server: str) -> str:
    """What to do when the pool has no client for `server` and none will be installed."""
    if not VERSION_RE.fullmatch(server):
        return (f"frida-server reports version {server[:20]!r}, not a release version such as 17.5.2, so no Frida "
                "client can be chosen for it")
    return (f"No Frida client {server} and automatic install is off; set MALIMITE_FRIDA_AUTO_INSTALL=1 or add a venv "
            f"under {pool_dir() / server}")


def runner_info() -> dict[str, Any]:
    """Runner-level hello fields."""
    return {"frida_clients": sorted(available(), key=_key), "frida_auto_install": auto_install()}


def ensure(server: str, emit: Callable[[dict[str, Any]], None]) -> str:
    """The python of the client for `server`, installing it when allowed. Emits runner.frida_client events and raises
    RuntimeError with what to do when there is none."""
    def event(state: str, version: str, match: str, error: str | None = None) -> None:
        data = {"state": state, "version": version, "match": match, **({"error": error} if error else {})}
        emit({"kind": "runner.frida_client", "source": "runner", "probe_id": None, "stack": [], "thread": None,
              "data": data})

    server = (server or "").strip()
    if not VERSION_RE.fullmatch(server):
        msg = (f"the device's frida-server reports no usable version; reading it needs root "
               "(adb root or su), and a client is only chosen for a release version such as 17.5.2")
        event("failed", server or "unknown", "exact", msg)
        raise RuntimeError(msg)
    found = resolve(server)
    if found:
        event("ready", found[0], found[2])
        return found[1]
    if not auto_install():
        msg = missing_reason(server)
        event("failed", server, "exact", msg)
        raise RuntimeError(msg)
    event("installing", server, "exact")
    try:
        python = install(server)
    except RuntimeError as exc:
        event("failed", server, "exact", str(exc))
        raise
    event("ready", server, "exact")
    return python


def install(version: str) -> str:
    """Create <pool>/<version>, a venv with frida==<version> (wheels only, from PyPI). Returns its python."""
    if not VERSION_RE.fullmatch(version):
        raise RuntimeError(f"not a Frida release version: {version!r}")
    root = pool_dir()
    root.mkdir(parents=True, exist_ok=True)
    with open(root / f".install-{version}.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)  # another session installing the same version: wait for it, then reuse
        have = available()
        if version in have:
            return have[version]
        if (root / version).exists() or (root / version).is_symlink():
            raise RuntimeError(f"{root / version} exists but is not a working frida {version} venv; remove it")
        tmp = Path(tempfile.mkdtemp(prefix=f".tmp-{version}-", dir=root))
        try:
            wheels = _build(tmp, version)
            os.rename(tmp, root / version)
        except Exception as exc:
            shutil.rmtree(tmp, ignore_errors=True)
            _record(root, {"version": version, "ok": False, "error": str(exc)[:500]})
            raise RuntimeError(f"Installing the Frida client {version} failed: {exc}") from None
        _record(root, {"version": version, "ok": True, "wheels": wheels})
        python = root / version / "bin" / "python"
        with _lock:
            _checked[str(python)] = (version, time.monotonic())
        log.info("installed Frida client %s in %s", version, root / version)
        return str(python)


def _env() -> dict[str, str]:
    """Only PyPI: no extra index or config file inherited from the runner's environment."""
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("PIP_", "UV_INDEX", "UV_EXTRA_INDEX", "UV_DEFAULT_INDEX", "UV_FIND_LINKS"))}
    env.update(PIP_CONFIG_FILE=os.devnull, UV_NO_CONFIG="1")
    return env


def _run(cmd: list[str]) -> None:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=INSTALL_TIMEOUT, env=_env())
    if proc.returncode != 0:
        raise RuntimeError(f"{Path(cmd[0]).name} failed: {(proc.stderr or proc.stdout).strip()[-400:]}")


def _build(venv: Path, version: str) -> list[dict[str, str]]:
    python = venv / "bin" / "python"
    pin = ["--only-binary=:all:", "--index-url", PYPI, f"frida=={version}"]
    uv = shutil.which("uv")
    if uv:
        _run([uv, "venv", "--quiet", "--allow-existing", "--python", sys.executable, str(venv)])
        _run([uv, "pip", "install", "--quiet", "--python", str(python), *pin])
    else:
        _run([sys.executable, "-m", "venv", str(venv)])
        _run([str(python), "-m", "pip", "install", "--quiet", "--disable-pip-version-check", *pin])
    got = _frida_version(python)
    if got != version:
        raise RuntimeError(f"the new venv imports frida {got or 'nothing'}, not {version}")
    wheels = []
    for dist in sorted(venv.glob("lib/python*/site-packages/*.dist-info")):
        record, wheel = dist / "RECORD", dist / "WHEEL"
        if not record.is_file() or dist.name.startswith(("pip-", "setuptools-")):
            continue
        tags = [line.split(":", 1)[1].strip().split("-") for line in wheel.read_text().splitlines()
                if line.startswith("Tag:")] if wheel.is_file() else []
        # The wheel file name: python, abi and platform tags each deduplicated and joined with "." (PEP 425).
        tag = "-".join(".".join(dict.fromkeys(t[i] for t in tags)) for i in range(3)) if tags else "unknown"
        wheels.append({"wheel": f"{dist.name[:-len('.dist-info')]}-{tag}.whl",
                       "record_sha256": hashlib.sha256(record.read_bytes()).hexdigest()})
    return wheels


def _record(root: Path, entry: dict[str, Any]) -> None:
    entry = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **entry}
    with open(root / "install.log", "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")
