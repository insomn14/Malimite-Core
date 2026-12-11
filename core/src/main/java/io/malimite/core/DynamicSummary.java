package io.malimite.core;

import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Reads {@code dynamic_summary.json}, which the web service writes when a dynamic-analysis session is
 * finalized (docs/dynamic-analysis ADR-005). The report and SARIF read this file; they never open the
 * dynamic database. A scan with no such file is rendered exactly as before, and an unreadable file is
 * ignored rather than allowed to break report generation.
 */
final class DynamicSummary {

    static final String FILE_NAME = "dynamic_summary.json";
    static final String RULE_PREFIX = "DYN-";

    private final JSONObject json;

    private DynamicSummary(JSONObject json) {
        this.json = json;
    }

    /** The summary in {@code dir}, or null when there is none or it cannot be parsed. */
    static DynamicSummary load(Path dir) {
        Path file = dir.resolve(FILE_NAME);
        if (!Files.isRegularFile(file)) return null;
        try {
            JSONObject obj = new JSONObject(Files.readString(file, StandardCharsets.UTF_8));
            return obj.optInt("schema_version", 0) == 1 ? new DynamicSummary(obj) : null;
        } catch (Exception e) {
            return null;
        }
    }

    static boolean isDynamicRule(String ruleId) {
        return ruleId != null && ruleId.startsWith(RULE_PREFIX);
    }

    /** {verdict, confidence, reason} for a static rule a session or a reviewer decided, or null. {@code verdict}
     * is the effective one; when a reviewer overrode it, {@code override} {verdict, reason, actor, at} and
     * {@code session_verdict} (absent when no session decided the rule) are passed through too. */
    JSONObject verdictFor(String ruleId) {
        if (ruleId == null) return null;
        JSONArray all = json.optJSONArray("verdicts");
        if (all == null) return null;
        for (int i = 0; i < all.length(); i++) {
            JSONObject v = all.optJSONObject(i);
            if (v != null && ruleId.equals(v.optString("rule_id"))) {
                JSONObject out = new JSONObject();
                out.put("verdict", v.optString("verdict"));
                out.put("confidence", v.optString("confidence"));
                out.put("reason", v.optString("reason"));
                JSONObject override = v.optJSONObject("override");
                if (override != null) {
                    out.put("override", override);
                    if (!v.isNull("session_verdict")) out.put("session_verdict", v.optString("session_verdict"));
                }
                return out;
            }
        }
        return null;
    }

    /** The reviewer's override behind a {@code DYN-} finding (the summary lists it under the static rule id), or null. */
    JSONObject overrideForDynamicRule(String ruleId) {
        JSONObject v = isDynamicRule(ruleId) ? verdictFor(ruleId.substring(RULE_PREFIX.length())) : null;
        return v != null && v.has("override") ? v : null;
    }

    /** The flows a reviewer marked as evidence for this rule (a {@code DYN-} finding reads its base rule, as the
     * web UI does), flattened to {flow_id, session_id, method, url, status, note, actor, at}; null when none. A mark
     * whose flow row is gone keeps its note and actor, with no method/url/status. */
    JSONArray evidenceFor(String ruleId) {
        JSONObject all = ruleId == null ? null : json.optJSONObject("evidence");
        if (all == null) return null;
        JSONArray marks = all.optJSONArray(isDynamicRule(ruleId) ? ruleId.substring(RULE_PREFIX.length()) : ruleId);
        if (marks == null || marks.isEmpty()) return null;
        JSONArray out = new JSONArray();
        for (int i = 0; i < marks.length(); i++) {
            JSONObject m = marks.optJSONObject(i);
            if (m == null) continue;
            JSONObject e = new JSONObject();
            e.put("flow_id", m.optString("flow_id"));
            e.put("session_id", m.optString("session_id"));
            JSONObject f = m.optJSONObject("flow");
            if (f != null) {
                e.put("method", f.optString("method"));
                e.put("url", f.optString("scheme", "http") + "://" + f.optString("host") + f.optString("path"));
                if (!f.isNull("status")) e.put("status", f.opt("status"));
            }
            e.put("note", m.optString("note"));
            e.put("actor", m.optString("actor"));
            if (m.has("at") && !m.isNull("at")) e.put("at", m.opt("at"));
            out.put(e);
        }
        return out.isEmpty() ? null : out;
    }

    /** What the report template shows: counts, the verdict table, network observations, the consent record
     * and the disclaimer. Evidence is event numbers and masked summaries only. */
    JSONObject reportBlock() {
        JSONObject out = new JSONObject();
        for (String key : new String[]{"session", "verdict_counts", "verdicts", "network", "agents",
                                       "egress", "agent_actions", "unreviewed_drafts", "chat_transcript",
                                       "report_options", "disclaimer"}) {
            if (json.has(key)) out.put(key, json.get(key));
        }
        return out;
    }
}
