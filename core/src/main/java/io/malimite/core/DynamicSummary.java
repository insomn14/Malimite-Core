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

    /** {verdict, confidence, reason} for a static rule the session covered, or null. */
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
                return out;
            }
        }
        return null;
    }

    /** What the report template shows: counts, the verdict table, network observations, the consent record
     * and the disclaimer. Evidence is event numbers and masked summaries only. */
    JSONObject reportBlock() {
        JSONObject out = new JSONObject();
        for (String key : new String[]{"session", "verdict_counts", "verdicts", "network", "disclaimer"}) {
            if (json.has(key)) out.put(key, json.get(key));
        }
        return out;
    }
}
