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


def load_catalog(root: Path | None = None, strict: bool = False) -> dict[str, ProbeDef]:
    """Every valid probe under root, keyed by id. Invalid probes are skipped with a warning,
    or raise when strict (the lint test uses strict)."""
    root = root or probes_root()
    common = (root / "lib" / "common.js").read_text(encoding="utf-8")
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
