"""Correlation: turn a finished session's events into verdicts per static rule (PLAN.md 4.2).

Dynamic evidence can prove that something happened. It can almost never prove that it cannot happen.
So this module is deliberately asymmetric:

  CONFIRMED       an event matched a probe's `when` condition. Always carries evidence (event seqs).
  REFUTED         an event showed the opposite of what the finding states, for a finding that claims an absence
                  (MASTG-TEST-0324b "Root Detection Absent" against a runtime root check). Positive evidence
                  only, like CONFIRMED: silence never refutes. If one rule has both, the verdict is INCONCLUSIVE.
  NOT_REPRODUCED  only when a rule says so AND the session established coverage for that rule: a guided session
                  in which the tester ticked the rule's checklist step AND a probe covering the rule emitted at
                  least one event. A tick alone, or probe silence alone, is never coverage. A manual session can
                  never produce it, and neither can an automated one until it records coverage the same way.
  INCONCLUSIVE    the probe ran but nothing decided the rule, the app detected Frida, or the probe failed.
  NOT_TESTED      no probe was selected for the rule. Not stored here: absence of a row means this.

Conditions are declarative data from the probe manifest. There is no eval and no free code. A condition is
a dict whose keys are `kind` (exact name, or a prefix ending in `*`), `data.<dotted.path>` with a scalar
(equality) or one operator {equals, matches, in, exists}, plus the session-level keys `none_of_kind` and
`session_min_duration_s`.
"""
import re
from typing import Any

MAX_EVIDENCE = 20
ANTI_INSTRUMENTATION_KINDS = ("detect.frida",)
_SESSION_KEYS = {"none_of_kind", "session_min_duration_s"}
_RANK = {"CONFIRMED": 3, "INCONCLUSIVE": 2, "NOT_REPRODUCED": 1}
_CONF = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}


def _kind_matches(pattern: str, kind: str) -> bool:
    return kind.startswith(pattern[:-1]) if pattern.endswith("*") else kind == pattern


def _dig(data: Any, path: str) -> tuple[bool, Any]:
    cur = data
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return False, None
        cur = cur[part]
    return True, cur


def _value_matches(spec: Any, found: bool, value: Any) -> bool:
    if isinstance(spec, dict):
        if set(spec) - {"equals", "matches", "in", "exists"}:
            return False  # an unknown operator never matches: a typo must not turn into a CONFIRMED
        if "exists" in spec and bool(spec["exists"]) != found:
            return False
        if "equals" in spec and not (found and value == spec["equals"]):
            return False
        if "in" in spec and not (found and value in spec["in"]):
            return False
        if "matches" in spec:
            if not (found and isinstance(value, str)):
                return False
            try:
                if re.search(spec["matches"], value) is None:
                    return False
            except re.error:
                return False
        return True
    return found and value == spec


def event_matches(when: dict[str, Any], ev: dict[str, Any]) -> bool:
    """True when the event satisfies every event-level key of `when`. Session-level keys are ignored here."""
    keys = [k for k in when if k not in _SESSION_KEYS]
    if not keys:
        return False
    for key in keys:
        spec = when[key]
        if key == "kind":
            if not _kind_matches(str(spec), str(ev.get("kind", ""))):
                return False
        elif key.startswith("data."):
            found, value = _dig(ev.get("data") or {}, key[5:])
            if not _value_matches(spec, found, value):
                return False
        else:
            return False  # unknown key: refuse to match rather than guess
    return True


def session_conditions_hold(when: dict[str, Any], events: list[dict[str, Any]], duration_s: float) -> bool:
    """For rules with no event-level key: `none_of_kind` and/or `session_min_duration_s`."""
    if not (set(when) & _SESSION_KEYS):
        return False
    if "none_of_kind" in when:
        kinds = [str(k) for k in when["none_of_kind"]]
        if any(_kind_matches(k, str(e.get("kind", ""))) for e in events for k in kinds):
            return False
    if "session_min_duration_s" in when and duration_s < float(when["session_min_duration_s"]):
        return False
    return True


def evaluate(session: dict[str, Any], probes: list[dict[str, Any]], events: list[dict[str, Any]],
             duration_s: float) -> list[dict[str, Any]]:
    """`probes`: [{id, rules: [...], verdict: [{when, rule, result, confidence}]}] for the probes the session ran.
    Returns one verdict per rule that at least one selected probe maps to."""
    mode = session.get("mode") or "manual"
    ticked = set(session.get("checklist") or {})
    emitted = {str(e.get("probe_id") or "").split("@")[0] for e in events} - {""}
    errored = session.get("state") == "error"
    instrumentation_seen = [e for e in events if any(_kind_matches(k, str(e.get("kind", ""))) for k in ANTI_INSTRUMENTATION_KINDS)]
    runtime_errors = [e for e in events if e.get("kind") == "runtime.error"]

    by_rule: dict[str, list[dict[str, Any]]] = {}
    for probe in probes:
        for rule_id in probe.get("rules", []):
            by_rule.setdefault(rule_id, []).append(probe)

    out: list[dict[str, Any]] = []
    for rule_id in sorted(by_rule):
        # The strongest event-backed candidate per outcome; events can confirm a finding or refute it.
        best: dict[str, dict[str, Any]] = {}
        for probe in by_rule[rule_id]:
            for vr in probe.get("verdict", []):
                if vr["rule"] != rule_id or vr["result"] not in ("CONFIRMED", "REFUTED"):
                    continue
                hits = [e for e in events if event_matches(vr["when"], e)]
                if not hits:
                    continue
                cand = {"verdict": vr["result"], "confidence": vr["confidence"], "probe_id": probe["id"],
                        "severity": vr.get("severity") if vr["result"] == "CONFIRMED" else None,
                        "evidence": [e["seq"] for e in hits[:MAX_EVIDENCE]],
                        "reason": f"{len(hits)} event(s) matched the probe's condition"
                                  + ("" if vr["result"] == "CONFIRMED" else ", which contradicts this finding")}
                held = best.get(vr["result"])
                if held is None or _CONF[cand["confidence"]] > _CONF[held["confidence"]]:
                    best[vr["result"]] = cand
        if len(best) == 2:
            seqs = sorted(set(best["CONFIRMED"]["evidence"]) | set(best["REFUTED"]["evidence"]))[:MAX_EVIDENCE]
            decided = _inc(best["CONFIRMED"]["probe_id"],
                           "Runtime evidence both supports and contradicts this finding.", seqs)
        else:
            decided = next(iter(best.values()), None)
        if decided is None:
            coverage = _coverage(mode, rule_id in ticked, any(p["id"] in emitted for p in by_rule[rule_id]))
            decided = _undecided(rule_id, by_rule[rule_id], events, duration_s, coverage, errored,
                                 instrumentation_seen, runtime_errors)
        decided["rule_id"] = rule_id
        out.append(decided)
    return out


def confirming_events(rule_id: str, probes: list[dict[str, Any]], events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Every event that matched a CONFIRMED condition for the rule, uncapped (per-occurrence attribution reads them)."""
    whens = [vr["when"] for p in probes if rule_id in p.get("rules", []) for vr in p.get("verdict", [])
             if vr["rule"] == rule_id and vr["result"] == "CONFIRMED"]
    return [e for e in events if any(event_matches(w, e) for w in whens)]


def _coverage(mode: str, ticked: bool, emitted: bool) -> str | None:
    """None when the session proved coverage for the rule, otherwise why it did not."""
    if mode != "guided":
        return f"Nothing was observed, but a {mode} session does not establish coverage, so this cannot be reported " \
               "as not reproduced."
    if not ticked:
        return "Nothing was observed, but the tester did not tick this rule's checklist step, so coverage is not " \
               "established."
    if not emitted:
        return "The checklist step was ticked, but no probe covering this rule emitted an event, so there is no " \
               "evidence the feature ran under the probe."
    return None


def _undecided(rule_id, probes, events, duration_s, coverage, errored, instrumentation, runtime_errors) -> dict[str, Any]:
    probe_id = probes[0]["id"]
    if errored:
        return _inc(probe_id, "The session ended in an error, so the probe's silence means nothing.")
    if instrumentation:
        return _inc(probe_id, "The app detected instrumentation (detect.frida), so missing events cannot be trusted.",
                    [e["seq"] for e in instrumentation[:MAX_EVIDENCE]])
    if runtime_errors:
        return _inc(probe_id, "A probe reported a runtime error during the session.",
                    [e["seq"] for e in runtime_errors[:MAX_EVIDENCE]])
    for probe in probes:
        for vr in probe.get("verdict", []):
            if vr["rule"] != rule_id or vr["result"] in ("CONFIRMED", "REFUTED"):
                continue  # event-backed outcomes were decided above
            if not session_conditions_hold(vr["when"], events, duration_s):
                continue
            if vr["result"] == "NOT_REPRODUCED":
                if coverage is None:
                    return {"verdict": "NOT_REPRODUCED", "confidence": vr["confidence"], "probe_id": probe["id"],
                            "evidence": [], "reason": "Not reproduced in this session. This is not proof that the "
                                                      "app is safe."}
                return _inc(probe["id"], coverage)
            return {"verdict": "INCONCLUSIVE", "confidence": vr["confidence"], "probe_id": probe["id"],
                    "evidence": [], "reason": "The probe observed nothing that decides this rule."}
    return _inc(probe_id, "The probe ran, but no verdict rule matched or applied.")


def _inc(probe_id: str, reason: str, evidence: list[int] | None = None) -> dict[str, Any]:
    return {"verdict": "INCONCLUSIVE", "confidence": "LOW", "probe_id": probe_id, "evidence": evidence or [],
            "reason": reason}


def summarize(verdicts: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"CONFIRMED": 0, "REFUTED": 0, "NOT_REPRODUCED": 0, "INCONCLUSIVE": 0}
    for v in verdicts:
        counts[v["verdict"]] += 1
    return counts
