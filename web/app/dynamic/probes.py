"""Probe catalog: loads probes/<platform>/*.yaml from the repo and pins each probe by hash.

A probe's identity is the SHA-256 of the exact Frida source the runner will execute: the shared
lib (probes/lib/common.js) followed by the probe script. The session records that hash, and the
runner refuses to load source whose hash differs (PROTOCOL.md, section 4).
"""
import hashlib
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from ..config import settings
from .models import ProbeManifest, ProbeParam

log = logging.getLogger("malimite")


@dataclass(frozen=True)
class ProbeDef:
    manifest: ProbeManifest
    lib: str    # probes/lib/common.js
    body: str   # the probe's own script

    @property
    def source(self) -> str:
        """lib + body, exactly what the hash pins."""
        return self.lib + "\n" + self.body

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.source.encode("utf-8")).hexdigest()


def probes_root() -> Path:
    return Path(settings.dynamic_probes_dir)


def user_root() -> Path | None:
    """Where approved probe drafts live (settings.dynamic_probes_user_dir). Probes here are loaded
    next to the repo's own, with the same shared lib and the same hash pinning; the repo tree is
    never written to. None when the directory does not exist yet."""
    path = Path(settings.dynamic_probes_user_dir)
    return path if path.is_dir() else None


def load_catalog(root: Path | None = None, strict: bool = False) -> dict[str, ProbeDef]:
    """Every valid probe under root, keyed by id. Invalid probes are skipped with a warning,
    or raise when strict (the lint test uses strict). Loading the default root also picks up the
    user directory's approved drafts."""
    explicit = root is not None
    root = root or probes_root()
    common = (root / "lib" / "common.js").read_text(encoding="utf-8")
    out = _load_dir(root, common, strict)
    extra = None if explicit else user_root()
    if extra is not None:
        for probe_id, defn in _load_dir(extra, common, strict).items():
            if probe_id in out:
                raise ValueError(f"approved probe {probe_id} shadows a built-in probe")
            out[probe_id] = defn
    return out


def _load_dir(root: Path, common: str, strict: bool) -> dict[str, ProbeDef]:
    out: dict[str, ProbeDef] = {}
    for path in sorted(root.glob("*/*.yaml")):
        try:
            manifest = ProbeManifest.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")) or {})
            if manifest.platform != path.parent.name:
                raise ValueError(f"platform {manifest.platform!r} does not match directory {path.parent.name!r}")
            body = (path.parent / manifest.script).read_text(encoding="utf-8")
        except (OSError, yaml.YAMLError, ValidationError, ValueError) as exc:
            if strict:
                raise
            log.warning("skipping probe %s: %s", path, exc)
            continue
        if manifest.id in out:
            raise ValueError(f"duplicate probe id {manifest.id}")
        out[manifest.id] = ProbeDef(manifest, common, body)
    return out


def resolve_params(defn: ProbeDef, given: dict[str, Any]) -> dict[str, Any]:
    """Merge caller params over the manifest defaults. Unknown names and wrong types are errors."""
    specs: dict[str, ProbeParam] = defn.manifest.params
    unknown = sorted(set(given) - set(specs))
    if unknown:
        raise ValueError(f"unknown params for {defn.manifest.id}: {unknown}")
    out: dict[str, Any] = {}
    for name, spec in specs.items():
        value = given.get(name, spec.default)
        py_type = {"bool": bool, "int": int, "str": str}[spec.type]
        if not isinstance(value, py_type) or (py_type is int and isinstance(value, bool)):
            raise ValueError(f"param {name} must be {spec.type}")
        out[name] = value
    return out
