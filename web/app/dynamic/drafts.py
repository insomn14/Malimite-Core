"""Probe drafts: what dynamic_propose_probe stores, and what approving one writes to disk.

A draft is text. It is never loaded into a session and never sent to a device: the assistant
writes it, a human reads it in the Probe Library, and only an explicit approve copies the manifest
and script into settings.dynamic_probes_user_dir, where load_catalog() picks it up and pins it by
hash like any built-in probe (PLAN.md 9, A7). The repo's own probes/ tree is never written to.
"""
import hashlib
import json
import re
import time
import uuid
from pathlib import Path
from typing import Any

import aiosqlite
import yaml
from pydantic import ValidationError

from ..config import settings
from . import probes
from .models import ProbeManifest
from .store import dynamic_db_path, ensure_dynamic_store, migrated_db_path

MANIFEST_MAX = 8_000
SCRIPT_MAX = 40_000
_SCRIPT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{0,60}\.js$")


class DraftError(ValueError):
    pass


def validate(manifest_yaml: str, script: str) -> ProbeManifest:
    """Parse and check a proposed probe. Raises DraftError with a message meant for the model."""
    if len(manifest_yaml) > MANIFEST_MAX or len(script) > SCRIPT_MAX:
        raise DraftError(f"too large: manifest max {MANIFEST_MAX} chars, script max {SCRIPT_MAX}")
    if not script.strip():
        raise DraftError("script is empty")
    try:
        data = yaml.safe_load(manifest_yaml)
    except yaml.YAMLError as exc:
        raise DraftError(f"manifest is not valid YAML: {exc}") from None
    if not isinstance(data, dict):
        raise DraftError("manifest must be a YAML mapping")
    try:
        manifest = ProbeManifest.model_validate(data)
    except ValidationError as exc:
        raise DraftError(f"manifest does not match the probe schema: {exc.errors()[0]['msg']} "
                         f"at {'.'.join(str(p) for p in exc.errors()[0]['loc'])}") from None
    if manifest.intrusiveness == "bypass":
        raise DraftError("a draft may not declare intrusiveness: bypass — a control-disabling probe is "
                         "written and reviewed by a human, not proposed by the assistant")
    if not _SCRIPT_NAME_RE.match(manifest.script):
        raise DraftError("script must be a plain file name like my-probe.js")
    if manifest.id in probes.load_catalog():
        raise DraftError(f"probe id {manifest.id} already exists in the catalog; pick another id")
    return manifest


def _sha256(script: str) -> str:
    """The same pinning load_catalog() does: shared lib + the probe body."""
    lib = (probes.probes_root() / "lib" / "common.js").read_text(encoding="utf-8")
    return hashlib.sha256((lib + "\n" + script).encode("utf-8")).hexdigest()


async def create(scan_dir: Path, *, chat_session_id: str | None, manifest_yaml: str, script: str,
                 rationale: str = "") -> dict[str, Any]:
    manifest = validate(manifest_yaml, script)
    draft_id = uuid.uuid4().hex[:12]
    row = {"id": draft_id, "created_at": int(time.time() * 1000), "chat_session_id": chat_session_id,
           "probe_id": manifest.id, "platform": manifest.platform, "title": manifest.title,
           "rationale": rationale[:2000], "manifest_yaml": manifest_yaml, "script": script,
           "sha256": _sha256(script), "status": "draft", "decided_at": None, "decided_by": None}
    path = await ensure_dynamic_store(scan_dir)
    async with aiosqlite.connect(path) as db:
        await db.execute(
            "INSERT INTO dyn_probe_drafts (id, created_at, chat_session_id, probe_id, platform, title, rationale, "
            "manifest_yaml, script, sha256, status) VALUES (?,?,?,?,?,?,?,?,?,?,'draft')",
            (row["id"], row["created_at"], chat_session_id, manifest.id, manifest.platform, manifest.title,
             row["rationale"], manifest_yaml, script, row["sha256"]))
        await db.commit()
    return row


async def listing(scan_dir: Path, status: str | None = None) -> list[dict[str, Any]]:
    path = await migrated_db_path(scan_dir)
    if path is None:
        return []
    sql = ("SELECT id, created_at, chat_session_id, probe_id, platform, title, rationale, sha256, status, "
           "decided_at, decided_by FROM dyn_probe_drafts")
    args: list[Any] = []
    if status:
        sql += " WHERE status = ?"
        args.append(status)
    sql += " ORDER BY created_at DESC"
    async with aiosqlite.connect(path) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(sql, args) as cur:
            return [dict(r) for r in await cur.fetchall()]


async def get(scan_dir: Path, draft_id: str) -> dict[str, Any] | None:
    path = await migrated_db_path(scan_dir)
    if path is None:
        return None
    async with aiosqlite.connect(path) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("SELECT * FROM dyn_probe_drafts WHERE id = ?", (draft_id,)) as cur:
            row = await cur.fetchone()
    return dict(row) if row else None


async def decide(scan_dir: Path, draft_id: str, *, approve: bool, actor: str) -> dict[str, Any]:
    """Approve (write the probe into the user catalog) or reject a draft. A draft is decided once."""
    row = await get(scan_dir, draft_id)
    if row is None:
        raise DraftError("draft not found")
    if row["status"] != "draft":
        raise DraftError(f"this draft was already {row['status']}")
    if approve:
        manifest = validate(row["manifest_yaml"], row["script"])
        target = Path(settings.dynamic_probes_user_dir) / manifest.platform
        target.mkdir(parents=True, exist_ok=True)
        stem = Path(manifest.script).stem
        (target / manifest.script).write_text(row["script"], encoding="utf-8")
        (target / f"{stem}.yaml").write_text(row["manifest_yaml"], encoding="utf-8")
        app_name = package = None
        try:
            meta_json = json.loads((scan_dir / "meta.json").read_text(encoding="utf-8"))
            app_name = meta_json.get("filename") or None
            package = meta_json.get("package") or meta_json.get("bundle_id") or None
        except (OSError, ValueError):
            pass
        if not package:
            try:
                scan_json = json.loads((scan_dir / "scan.json").read_text(encoding="utf-8"))
                package = scan_json.get("bundleIdentifier") or None
            except (OSError, ValueError):
                pass
        (target / f"{stem}.meta.json").write_text(json.dumps({
            "origin": "ai",
            "draft_id": draft_id,
            "scan_id": scan_dir.name,
            "package": package,
            "app_name": app_name,
            "approved_by": actor,
            "approved_at": int(time.time() * 1000),
        }, indent=2), encoding="utf-8")
    path = dynamic_db_path(scan_dir)
    async with aiosqlite.connect(path) as db:
        await db.execute("UPDATE dyn_probe_drafts SET status = ?, decided_at = ?, decided_by = ? WHERE id = ?",
                         ("approved" if approve else "rejected", int(time.time() * 1000), actor, draft_id))
        await db.commit()
    return dict(row, status="approved" if approve else "rejected", decided_by=actor)
