"""Per-occurrence evidence: which static locations of a CONFIRMED rule actually ran under the probe.

A verdict stays per rule (PLAN.md 15). This module only says, for each static occurrence of that rule, whether a
matching event's Java stack passed through it. A location is attributable when it names code a stack frame can
name: a FUNCTION (class + method, or "<class>" for a class-level hit) or a CLASS. RESOURCE, BINARY and STRING
occurrences carry no class + method pair, so they are reported as not attributable instead of guessed at.

Stack frames look like "pkg.Outer$Inner.method(File.java:12)". Static locations come from JADX, which renames
short obfuscated names (class "m0" becomes "C2476m0", method "a" becomes "m6028a" or "mo1997a", package "a"
becomes "p001a"). Both sides are normalized by dropping those aliases before comparing.
"""
import re
from typing import Any

MAX_EVENTS = 5
# ponytail: reverses JADX's default alias scheme only; a scan made with a custom rename mapping will not match.
_CLASS_ALIAS = re.compile(r"^(?:Abstract|Interface|Enum|Annotation)?C\d+([A-Za-z_$].*)$")
_PKG_ALIAS = re.compile(r"^p\d+([A-Za-z_$].*)$")
_METHOD_ALIAS = re.compile(r"^mo?\d+([A-Za-z_$].*)$")
# The static scan reports a lambda body under the method that declares it (JadxIngest.foldLambdas), so a
# lambda frame maps to that method: javac/D8 "lambda$run$2[$suffix]", Kotlin "run$lambda$0" / "run$lambda-0".
_LAMBDA = re.compile(r"^(?:lambda\$(\w+?)\$\d+(?:\$.*)?|(\w+?)\$lambda[$-]?\d+.*)$")


def _norm_class(fqcn: str) -> str:
    parts = fqcn.split(".")
    pkgs = [_PKG_ALIAS.sub(r"\1", p) for p in parts[:-1]]
    cls = "$".join(_CLASS_ALIAS.sub(r"\1", c) for c in parts[-1].split("$"))
    return ".".join(pkgs + [cls])


def _norm_method(name: str) -> str:
    name = _METHOD_ALIAS.sub(r"\1", name)
    m = _LAMBDA.match(name)
    return (m.group(1) or m.group(2)) if m else name


def parse_frame(frame: str) -> tuple[str, str] | None:
    """(normalized class, normalized method) of one stack frame, or None when it is not a Java frame."""
    head = frame.split("(", 1)[0].strip()
    cls, dot, method = head.rpartition(".")
    if not dot or not cls or not method:
        return None
    return _norm_class(cls), _norm_method(method)


def location(row: dict[str, Any]) -> tuple[str, str | None] | None:
    """(normalized class, normalized method or None for class level) of a static occurrence, or None."""
    kind, name, loc = row.get("affected_type"), row.get("affected_name") or "", row.get("evidence_location") or ""
    if kind == "FUNCTION" and name and loc.endswith("." + name):
        cls = loc[: -len(name) - 1]
        return _norm_class(cls), None if name == "<class>" else _norm_method(name)
    if kind == "CLASS" and name:
        return _norm_class(name), None
    return None


def _key(row: dict[str, Any]) -> tuple[str, str, str]:
    """Same identity the UI uses for "N unique" locations (assetDedupeKey in web/index.html)."""
    return tuple(str(row.get(k) or "").strip().lower() for k in ("affected_type", "affected_name", "evidence_location"))


def attribute(rows: list[dict[str, Any]], hits: list[dict[str, Any]]) -> tuple[dict[int, dict[str, Any]], dict[str, int]]:
    """rows: the rule's static occurrences {id, affected_type, affected_name, evidence_location}.
    hits: the events that confirmed the rule {seq, stack}.
    Returns ({row id: occurrence}, {total, attributable, triggered}) where counts are over unique locations and an
    occurrence is {attributable: false} or {attributable: true, triggered, events, frame}."""
    frames = [(e["seq"], f, parse_frame(f)) for e in hits for f in (e.get("stack") or [])]
    per_row: dict[int, dict[str, Any]] = {}
    seen: dict[tuple[str, str, str], dict[str, Any]] = {}
    for row in rows:
        key = _key(row)
        if key not in seen:
            loc = location(row)
            if loc is None:
                seen[key] = {"attributable": False}
            else:
                cls, method = loc
                match = [(seq, f) for seq, f, p in frames if p and p[0] == cls and (method is None or p[1] == method)]
                seqs = sorted({seq for seq, _ in match})
                seen[key] = {"attributable": True, "triggered": bool(seqs), "events": seqs[:MAX_EVENTS],
                             "frame": match[0][1] if match else None}
        per_row[row["id"]] = seen[key]
    counts = {"total": len(seen), "attributable": sum(o["attributable"] for o in seen.values()),
              "triggered": sum(bool(o.get("triggered")) for o in seen.values())}
    return per_row, counts

