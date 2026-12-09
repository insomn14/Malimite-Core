"""Manages scan lifecycle: create, run CLI JAR, persist state."""
import asyncio
import json
import logging
import os
import re
import shutil
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import HTTPException

from .config import settings
from .models import ScanDetail, ScanMeta
from . import db, notify

log = logging.getLogger(__name__)

# Pre-rename default (Mailmite → Malimite). Migrated into settings.scan_dir on access.
_LEGACY_SCAN_DIRS = (Path("/tmp/mailmite-scans"),)

# ── scan concurrency + rate limiting ────────────────────────────────────────────────────────
# Full scans spawn a Ghidra/JADX subprocess each — bounded separately from heavy_concurrency
# (on-demand single-function decompiles, much cheaper). A request beyond max_concurrent_scans
# still gets a scan_id immediately and queues (state stays "queued" — see create_scan()/_run())
# rather than being rejected, so pipeline callers (e.g. tools/malimite-ci) don't need their own
# retry/backoff logic for this specific case.
_scan_sems: dict = {}           # one Semaphore per running event loop, same pattern as agent/ondemand.py
_SCAN_START_HITS: deque = deque()  # monotonic timestamps of recent scan starts (global sliding window)


def _scan_sem() -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    if loop not in _scan_sems:
        _scan_sems.clear()
        _scan_sems[loop] = asyncio.Semaphore(max(1, settings.max_concurrent_scans))
    return _scan_sems[loop]


def _check_scan_rate_limit() -> None:
    """Raises 429 if scans are being started faster than scan_rate_per_min. Separate from
    chat_rate_per_min (that one guards LLM spend specifically); this guards raw scan starts —
    a CI pipeline misconfigured to retry in a tight loop shouldn't be able to flood the queue."""
    if settings.scan_rate_per_min <= 0:
        return
    now = time.monotonic()
    while _SCAN_START_HITS and now - _SCAN_START_HITS[0] > 60:
        _SCAN_START_HITS.popleft()
    if len(_SCAN_START_HITS) >= settings.scan_rate_per_min:
        wait = max(1, int(60 - (now - _SCAN_START_HITS[0])) + 1)
        raise HTTPException(status_code=429, detail="Too many scans started recently; try again shortly",
                            headers={"Retry-After": str(wait)})
    _SCAN_START_HITS.append(now)


# ── helpers ──────────────────────────────────────────────────────────────────

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _scan_dir(scan_id: str) -> Path:
    return settings.scan_dir / scan_id


def _meta_path(scan_id: str) -> Path:
    return _scan_dir(scan_id) / "meta.json"


def _read_meta(scan_id: str) -> Optional[dict]:
    p = _meta_path(scan_id)
    if not p.exists():
        return None
    return json.loads(p.read_text())


def _write_meta(scan_id: str, meta: dict) -> None:
    # '_'-prefixed keys (e.g. the per-upload LLM key) live only in the in-memory dict handed to _run;
    # they must never reach disk.
    _meta_path(scan_id).write_text(json.dumps({k: v for k, v in meta.items() if not k.startswith("_")}, indent=2))


def scrub_stored_keys() -> int:
    """Remove plaintext per-upload LLM keys that older versions persisted in meta.json. Returns files fixed."""
    fixed = 0
    if not settings.scan_dir.exists():
        return 0
    for d in settings.scan_dir.iterdir():
        p = d / "meta.json"
        try:
            meta = json.loads(p.read_text())
        except (OSError, ValueError):
            continue
        if isinstance(meta, dict) and any(k.startswith("_") for k in meta):
            p.write_text(json.dumps({k: v for k, v in meta.items() if not k.startswith("_")}, indent=2))
            fixed += 1
    return fixed


def reap_stale_running_scans() -> int:
    """Mark scans stuck in queued/running as errored at process startup.

    Their background task lived in a previous process (killed by a container
    restart, OOM, or crash) — on a fresh start no task can possibly still be
    running them, so any meta.json still saying queued/running is orphaned.
    Returns the number of scans reaped.
    """
    if not settings.scan_dir.exists():
        return 0
    reaped = 0
    for d in settings.scan_dir.iterdir():
        meta = _read_meta(d.name)
        if not meta or meta.get("state") not in ("queued", "running"):
            continue
        meta["state"] = "error"
        meta["finished_at"] = _now()
        meta["exit_code"] = -1
        _write_meta(d.name, meta)
        try:
            with open(d / "analysis.log", "a") as f:
                f.write("\n[malimite] scan interrupted: the server restarted while this scan was in progress.\n")
        except OSError:
            pass
        reaped += 1
    if reaped:
        log.warning("Reaped %d stale queued/running scan(s) left over from a previous process", reaped)
    return reaped


def delete_expired_scans(retention_days: Optional[int] = None) -> int:
    """Deletes every scan directory whose created_at is older than retention_days. A no-op when
    retention_days is 0/None (the default — keep everything, matching behavior before this
    existed). Age is measured from created_at, not finished_at/mtime, so a scan stuck in
    queued/running/error still ages out on schedule rather than lingering forever. Currently
    running scans (state in queued/running) are skipped even past retention, since deleting a
    scan's own output directory out from under its in-flight CLI subprocess would corrupt it —
    they'll be swept on the next run once finished. Returns the number of scans deleted."""
    days = settings.scan_retention_days if retention_days is None else retention_days
    if not days or days <= 0:
        return 0
    if not settings.scan_dir.exists():
        return 0
    cutoff = datetime.now(timezone.utc).timestamp() - (days * 86400)
    deleted = 0
    for d in settings.scan_dir.iterdir():
        if not d.is_dir():
            continue
        meta = _read_meta(d.name)
        if not meta:
            continue
        if meta.get("state") in ("queued", "running"):
            continue
        created_at = meta.get("created_at")
        if not created_at:
            continue
        try:
            created_ts = datetime.fromisoformat(created_at).timestamp()
        except ValueError:
            continue
        if created_ts >= cutoff:
            continue
        try:
            shutil.rmtree(d)
            deleted += 1
        except OSError:
            log.warning("Could not delete expired scan directory %s", d, exc_info=True)
    if deleted:
        log.info("Retention: deleted %d scan(s) older than %d day(s)", deleted, days)
    return deleted


_PATH_KEYS = ("dbPath", "ipaPath", "packagePath")


def _is_under(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except (OSError, ValueError):
        return False


def _remap_legacy_path(raw: str, scan_dir: Path) -> Optional[str]:
    """Map a pre-rename /tmp/mailmite-scans path onto the current scan dir.

    Returns the remapped path only when it stays inside the scan directory and
    the target file exists. Existing valid paths are returned unchanged.
    """
    if not raw:
        return None
    path = Path(raw)
    if path.exists() and _is_under(path, scan_dir):
        return str(path)
    for legacy in _LEGACY_SCAN_DIRS:
        try:
            rel = path.resolve(strict=False).relative_to(legacy.resolve())
        except (OSError, ValueError):
            continue
        mapped = (settings.scan_dir / rel).resolve()
        if mapped.exists() and _is_under(mapped, scan_dir):
            return str(mapped)
    return str(path) if path.exists() and _is_under(path, scan_dir) else None


def _discover_sqlite(scan_dir: Path) -> Optional[str]:
    matches = sorted(
        p for p in scan_dir.glob("*.sqlite")
        if p.is_file() and not p.name.endswith(("-wal", "-shm"))
    )
    if len(matches) == 1 and _is_under(matches[0], scan_dir):
        return str(matches[0])
    return None


def _rewrite_legacy_scan_json(scan_id: str, data: dict) -> dict:
    """Rewrite stale Mailmite paths in scan.json and persist when they change."""
    scan_dir = _scan_dir(scan_id)
    changed = False
    for key in _PATH_KEYS:
        raw = data.get(key)
        if not isinstance(raw, str) or not raw:
            continue
        mapped = _remap_legacy_path(raw, scan_dir)
        if mapped and mapped != raw:
            data[key] = mapped
            changed = True
    if not data.get("dbPath") or not Path(str(data.get("dbPath"))).exists():
        found = _discover_sqlite(scan_dir)
        if found and data.get("dbPath") != found:
            data["dbPath"] = found
            changed = True
    if changed:
        p = scan_dir / "scan.json"
        try:
            p.write_text(json.dumps(data, indent=2) + "\n")
            log.info("Rewrote legacy scan paths in %s", p)
        except OSError as e:
            log.warning("Could not persist rewritten scan.json for %s: %s", scan_id, e)
    return data


def _read_scan_json(scan_id: str) -> Optional[dict]:
    p = _scan_dir(scan_id) / "scan.json"
    if not p.exists():
        return None
    data = json.loads(p.read_text())
    if isinstance(data, dict):
        return _rewrite_legacy_scan_json(scan_id, data)
    return data


def migrate_legacy_scan_dirs() -> int:
    """Move scan folders from legacy Mailmite paths into settings.scan_dir.

    Returns the number of scan directories migrated. Safe to call repeatedly.
    """
    settings.scan_dir.mkdir(parents=True, exist_ok=True)
    moved = 0
    try:
        dest_root = settings.scan_dir.resolve()
    except OSError:
        dest_root = settings.scan_dir

    for legacy in _LEGACY_SCAN_DIRS:
        try:
            if not legacy.exists() or not legacy.is_dir():
                continue
            if legacy.resolve() == dest_root:
                continue
        except OSError:
            continue
        for child in list(legacy.iterdir()):
            if not child.is_dir():
                continue
            dest = settings.scan_dir / child.name
            if dest.exists():
                continue
            try:
                shutil.move(str(child), str(dest))
                moved += 1
            except OSError as e:
                log.warning("Failed to migrate scan %s from %s: %s", child.name, legacy, e)
        # Remove empty legacy root when possible
        try:
            if legacy.exists() and not any(legacy.iterdir()):
                legacy.rmdir()
        except OSError:
            pass
    if moved:
        log.info("Migrated %d scan(s) from legacy Mailmite scan dirs → %s", moved, settings.scan_dir)
    rewritten = 0
    if settings.scan_dir.exists():
        for child in settings.scan_dir.iterdir():
            if child.is_dir() and (child / "scan.json").exists():
                before = (child / "scan.json").read_text()
                _read_scan_json(child.name)
                try:
                    if (child / "scan.json").read_text() != before:
                        rewritten += 1
                except OSError:
                    pass
    if rewritten:
        log.info("Rewrote legacy db/ipa paths in %d scan.json file(s)", rewritten)
    return moved


# ── public API ────────────────────────────────────────────────────────────────

def list_scans() -> list[ScanMeta]:
    migrate_legacy_scan_dirs()
    if not settings.scan_dir.exists():
        return []
    result = []
    for d in sorted(settings.scan_dir.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
        m = _read_meta(d.name)
        if m:
            result.append(ScanMeta(**m))
    return result


def get_scan_detail(scan_id: str) -> Optional[ScanDetail]:
    meta = _read_meta(scan_id)
    if not meta:
        return None
    detail = ScanDetail(**meta)
    scan_json = _read_scan_json(scan_id)
    if scan_json:
        detail.bundle_id = scan_json.get("bundleIdentifier")
        detail.bundle_executable = scan_json.get("bundleExecutable")
        detail.platform = scan_json.get("platform")
        detail.is_swift = scan_json.get("isSwift")
        detail.is_universal = scan_json.get("isUniversal")
        detail.architectures = scan_json.get("architectures", [])
        detail.version_name = scan_json.get("versionName") or None
        detail.db_path = scan_json.get("dbPath")
        detail.ipa_path = scan_json.get("ipaPath") or scan_json.get("packagePath")
        detail.team_id = scan_json.get("bundleTeamId")
        detail.provisioning_profile = scan_json.get("provisioningProfile")
        detail.provisioning_expiry = scan_json.get("provisioningExpiry")
        detail.min_sdk = scan_json.get("minSdk")
        detail.target_sdk = scan_json.get("targetSdk")
    if scan_json:
        detail.scan_mode = scan_json.get("scanMode")
        detail.rules_not_evaluated = scan_json.get("rulesNotEvaluated")

    d = _scan_dir(scan_id)
    detail.has_sarif = (d / "findings.sarif").exists()
    detail.has_html = (d / "report.html").exists()
    detail.has_log = (d / "analysis.log").exists()
    detail.has_package = next(d.glob("upload.*"), None) is not None

    # DB counts filled lazily by caller when needed
    return detail


def delete_scan(scan_id: str) -> bool:
    d = _scan_dir(scan_id)
    if not d.exists():
        return False
    import shutil
    shutil.rmtree(d)
    return True


# Must match HtmlReporter.TEMPLATE_VERSION. Bump both when the HTML layout changes.
HTML_REPORT_TEMPLATE_VERSION = "17"
_TEMPLATE_META = re.compile(r'<meta name="malimite-report-template" content="(\d+)">')


def report_template_version(html_path: Path) -> int | None:
    """The template version report.html was written with, from its meta tag (in the first 4 KB), or None."""
    try:
        with open(html_path, encoding="utf-8", errors="replace") as f:
            m = _TEMPLATE_META.search(f.read(4096))
    except OSError:
        return None
    return int(m.group(1)) if m else None


def report_warning(scan_id: str) -> str | None:
    """A message when report.html exists but was written by a malimite-cli.jar older than this server: such a report
    silently lacks what the newer template shows (verdict overrides, the Dynamic section). None when it is current."""
    html = _scan_dir(scan_id) / "report.html"
    if not html.is_file():
        return None
    have, want = report_template_version(html), int(HTML_REPORT_TEMPLATE_VERSION)
    if have is not None and have >= want:
        return None
    return (f"The HTML report was written by an older malimite-cli.jar (report template "
            f"{have if have is not None else 'unknown'}, this server needs {want}), so it is missing newer sections "
            f"such as verdict overrides. Rebuild the jar (mvn -pl cli -am package -DskipTests) and refresh the report.")


async def regenerate_report(scan_id: str) -> bool:
    """
    Re-build report.html and findings.sarif for the given scan from its current
    SQLite state. Returns True on success. Used after triage updates so reports
    reflect reviewer decisions immediately.
    """
    d = _scan_dir(scan_id)
    if not d.exists():
        return False
    try:
        proc = await asyncio.create_subprocess_exec(
            "java", "-cp", settings.cli_jar,
            "io.malimite.core.ReportRenderer", str(d),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await proc.communicate()
        if proc.returncode != 0:
            import logging as _logging
            _logging.getLogger("malimite").warning(
                "ReportRenderer failed for %s (rc=%s): %s",
                scan_id, proc.returncode, stderr.decode("utf-8", "replace")[:500])
            return False
        return True
    except Exception as exc:
        import logging as _logging
        _logging.getLogger("malimite").warning(
            "ReportRenderer subprocess error for %s: %s", scan_id, exc)
        return False


async def create_scan(
    ipa_bytes: bytes,
    filename: str,
    llm_enabled: bool,
    llm_provider: str,
    llm_mode: str,
    llm_model: str,
    llm_api_key: str = "",
    assessment_enabled: bool = True,
    decompiler: str = "jadx",
    ci_pipeline_url: Optional[str] = None,
    ci_commit_sha: Optional[str] = None,
    ci_triggered_by: Optional[str] = None,
    ios_engine: str = "",
    llm_concurrency: int = 0,
    max_enrich_functions: int = 0,
) -> ScanMeta:
    _check_scan_rate_limit()
    migrate_legacy_scan_dirs()
    settings.scan_dir.mkdir(parents=True, exist_ok=True)
    scan_id = str(uuid.uuid4())
    d = _scan_dir(scan_id)
    d.mkdir(parents=True)

    lower = filename.lower()
    ext = ".xapk" if lower.endswith(".xapk") else ".apk" if lower.endswith(".apk") else ".ipa"
    ipa_path = d / f"upload{ext}"
    ipa_path.write_bytes(ipa_bytes)

    meta = {
        "scan_id": scan_id,
        "filename": filename,
        "state": "queued",
        "created_at": _now(),
        "started_at": None,
        "finished_at": None,
        "exit_code": None,
        "llm_enabled": llm_enabled,
        "llm_provider": llm_provider,
        "llm_mode": llm_mode,
        "llm_model": llm_model,
        "assessment_enabled": assessment_enabled,
        # iOS only: "native" = Ghidra-free engine (Mach-O + ObjC metadata + lifted pseudocode); anything else = Ghidra.
        "ios_engine": "native" if ios_engine == "native" else "",
        # LLM enrichment tuning; 0 = CLI/provider default. Clamped so a request cannot ask for an unbounded burst.
        "llm_concurrency": max(0, min(int(llm_concurrency or 0), MAX_LLM_CONCURRENCY)),
        "max_enrich_functions": max(0, min(int(max_enrich_functions or 0), MAX_ENRICH_FUNCTIONS)),
        # Android-only (.apk/.xapk); ignored by the CLI for .ipa. "jadx" (default) or "asc"
        # (Droid ASC — falls back to jadx server-side if the asc/droidasc binary isn't installed).
        "decompiler": decompiler if decompiler in ("jadx", "asc") else "jadx",
        # Optional CI/CD provenance (e.g. set by tools/malimite-ci) — purely informational,
        # never read by _run()/the CLI invocation, just carried through to the API response
        # and meta.json so the web UI can show which scans came from automation.
        "ci_pipeline_url": (ci_pipeline_url or "").strip() or None,
        "ci_commit_sha": (ci_commit_sha or "").strip() or None,
        "ci_triggered_by": (ci_triggered_by or "").strip() or None,
        # in-memory only (stripped by _write_meta): used by _run to build the CLI environment
        "_llm_api_key": llm_api_key,
    }
    _write_meta(scan_id, meta)
    asyncio.create_task(_run(scan_id, ipa_path, d, meta))
    return ScanMeta(**{k: v for k, v in meta.items() if not k.startswith("_")})


# ── CLI argv ──────────────────────────────────────────────────────────────────

MAX_LLM_CONCURRENCY = 16
MAX_ENRICH_FUNCTIONS = 50_000


def _cli_cmd(ipa_path: Path, out_dir: Path, meta: dict) -> list[str]:
    """Build malimite-cli argv. Scan scope comes from --llm-mode even when LLM is off."""
    mode = (meta.get("llm_mode") or "summarize").strip() or "summarize"
    cmd = [
        "java", "-jar", settings.cli_jar,
        str(ipa_path),
        "--ghidra", settings.ghidra_home,
        "--out", str(out_dir),
        "--sarif",
        "--html",
        "--llm-mode", mode,
    ]
    if meta.get("llm_enabled") and meta.get("llm_provider") not in ("none", "", None):
        custom = _custom_provider(meta["llm_provider"])
        # the CLI knows custom endpoints as one provider ("custom"); llm_env() hands it the details
        cmd += ["--llm", "--llm-provider", "custom" if custom else meta["llm_provider"]]
        model = meta.get("llm_model") or (custom.get("models") or [""])[0] if custom else meta.get("llm_model")
        if model:
            cmd += ["--llm-model", model]
        if meta.get("llm_concurrency"):
            cmd += ["--llm-concurrency", str(meta["llm_concurrency"])]
        if meta.get("max_enrich_functions"):
            cmd += ["--max-enrich-functions", str(meta["max_enrich_functions"])]
    # Default CLI assessment=true; omit the flag when enabled so older picocli
    # jars with inverted --assessment polarity cannot disable the scan.
    if not meta.get("assessment_enabled", True):
        cmd += ["--no-assessment"]
    if meta.get("ios_engine") == "native":
        cmd += ["--ios-engine", "native"]
    # CLI default is jadx; only pass --decompiler when asc was explicitly picked (Android-only —
    # the CLI itself ignores this flag for .ipa). If droidasc isn't installed/configured on this
    # host, MalimiteAnalyzer falls back to jadx server-side and logs why — never a hard failure.
    if meta.get("decompiler") == "asc":
        cmd += ["--decompiler", "asc"]
    return cmd


def _custom_provider(provider: str) -> Optional[dict]:
    from .agent import llm_config  # local import: same cycle as llm_env()
    return llm_config.get_custom(provider)


def llm_env(provider: str, per_req_key: str = "") -> dict[str, str]:
    """Env vars the CLI (and the chat agent) need for the given LLM provider.

    Resolution order: an explicit per-request key (legacy upload-form override, kept for
    backward compatibility — see create_scan()) wins first, then whatever the Config tab has
    stored for this provider (agent.llm_config), then the server's own *_API_KEY/.env
    bootstrap (Settings) as the last fallback. The Config tab is the intended path going
    forward; per_req_key and the bare .env vars both still work so existing CI pipelines and
    docker-compose-only deployments keep working unchanged.
    """
    from .agent import llm_config  # local import: avoids a module-load cycle with agent.llm

    fields = llm_config.effective_fields(provider)
    env: dict[str, str] = {}
    if provider == "openai":
        key = per_req_key or fields.get("api_key", "")
        if key:
            env["OPENAI_API_KEY"] = key
    elif provider == "claude":
        key = per_req_key or fields.get("api_key", "")
        if key:
            env["ANTHROPIC_API_KEY"] = key
    elif provider == "deepseek":
        key = per_req_key or fields.get("api_key", "")
        if key:
            env["DEEPSEEK_API_KEY"] = key
        base = fields.get("base_url") or settings.deepseek_base_url
        if base:
            env["DEEPSEEK_BASE_URL"] = base
    elif provider == "ollama":
        env["OLLAMA_BASE_URL"] = fields.get("base_url") or settings.ollama_base_url or "http://localhost:11434"
        env["OLLAMA_OPTIONS"] = json.dumps(llm_config.ollama_options())   # read by core's OllamaProvider
    elif provider == "bedrock":
        if fields.get("access_key_id"):
            env["AWS_ACCESS_KEY_ID"] = fields["access_key_id"]
        if fields.get("secret_access_key"):
            env["AWS_SECRET_ACCESS_KEY"] = fields["secret_access_key"]
        env["AWS_REGION"] = fields.get("region") or settings.aws_region or "us-east-1"
        if fields.get("model_id"):
            env["BEDROCK_MODEL_ID"] = fields["model_id"]
    elif provider == "glm":
        key = per_req_key or fields.get("api_key", "")
        if key:
            env["GLM_API_KEY"] = key
        base = fields.get("base_url") or settings.glm_base_url
        if base:
            env["GLM_BASE_URL"] = base
    elif (custom := _custom_provider(provider)):
        env["CUSTOM_PROTOCOL"] = custom.get("protocol", "openai")
        env["CUSTOM_BASE_URL"] = custom["base_url"]
        if per_req_key or custom.get("api_key"):
            env["CUSTOM_API_KEY"] = per_req_key or custom["api_key"]
        hdrs = llm_config.custom_headers(custom)
        if hdrs:
            env["CUSTOM_HEADERS"] = json.dumps(hdrs)
    return env


# ── background runner ─────────────────────────────────────────────────────────

async def _counts_for_notification(scan_id: str) -> dict:
    """Unique-issue severity counts for the outbound alert, read the same way the Vulnerabilities
    tab reads them. Returns {} when the scan database is missing or unreadable — the notifier
    treats that as "nothing to report" rather than letting a broken database kill the alert path
    (a scan that produced no database already reports state=error, which alerts regardless)."""
    scan_json = _read_scan_json(scan_id) or {}
    db_path = scan_json.get("dbPath")
    executable = scan_json.get("bundleExecutable")
    if not db_path or not executable or not Path(db_path).exists():
        return {}
    return await db.get_vulnerability_counts(db_path, executable)


async def _run(scan_id: str, ipa_path: Path, out_dir: Path, meta: dict) -> None:
    # Stays "queued" (the state create_scan() already wrote) while waiting for a concurrency
    # slot — a scan blocked behind max_concurrent_scans other running scans is NOT "running" yet,
    # so the web UI and malimite-ci's poll loop both see an honest status instead of a scan that
    # looks started but whose Ghidra/JADX subprocess hasn't actually been spawned.
    async with _scan_sem():
        meta["state"] = "running"
        meta["started_at"] = _now()
        _write_meta(scan_id, meta)

        cmd = _cli_cmd(ipa_path, out_dir, meta)

        env = dict(os.environ)
        # Per-request key takes priority over the .env/settings key
        env.update(llm_env(meta.get("llm_provider", "none"), meta.get("_llm_api_key", "")))
        env["CUSTOM_SESSION"] = scan_id  # custom providers' {session} header placeholder

        log_path = out_dir / "analysis.log"
        try:
            with open(log_path, "w") as log_fh:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=log_fh,
                    stderr=asyncio.subprocess.STDOUT,
                    env=env,
                )
                exit_code = await proc.wait()
        except Exception as exc:
            log_path.write_text(f"Failed to start CLI: {exc}\n")
            exit_code = -1

        meta["state"] = "done" if exit_code == 0 else "error"
        meta["finished_at"] = _now()
        meta["exit_code"] = exit_code
        _write_meta(scan_id, meta)

        # Outbound Slack alert. Fires for every scan regardless of how it was started, so a scan
        # uploaded through the Web UI or picked up by the watcher alerts exactly like one from a
        # CI pipeline. Deliberately scheduled as its own task: the concurrency slot is released
        # here, so a slow or unreachable webhook can never keep a scan "running" from the queue's
        # point of view. All failures are swallowed inside notify.
        try:
            counts = await _counts_for_notification(scan_id)
        except Exception:
            log.warning("could not compute severity counts for the scan-finished alert", exc_info=True)
            counts = {}
        notify.schedule_scan_finished(
            scan_id, meta.get("filename") or scan_id, meta["state"], counts,
            executable=(_read_scan_json(scan_id) or {}).get("bundleExecutable"))
