package io.malimite.core;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertTrue;

class JadxIngestNscTest {

    @TempDir Path tmp;

    @Test
    void nscSnippetsPopulateResourceStrings() throws Exception {
        Path db = tmp.resolve("nsc.sqlite");
        try (SqliteStore store = new SqliteStore(db.toString())) {
            String xml = """
                    <network-security-config>
                      <base-config cleartextTrafficPermitted="true">
                        <trust-anchors>
                          <certificates src="user"/>
                        </trust-anchors>
                      </base-config>
                      <domain-config>
                        <pin-set expiration="2020-01-01">
                          <pin digest="SHA-256">abc=</pin>
                        </pin-set>
                      </domain-config>
                    </network-security-config>
                    """;
            JadxIngest.ingestNscSnippets(store, xml);
            List<Map<String, String>> rows = store.getResourceStrings();
            String joined = rows.stream().map(r -> r.get("value")).reduce("", (a, b) -> a + "\n" + b);
            assertTrue(joined.contains("cleartextTrafficPermitted=true"));
            assertTrue(joined.contains("trust-anchors-user") || joined.contains("src=\"user\""));
            assertTrue(joined.contains("pin-set-present") || joined.contains("pin-expiration"));
        }
    }

    /** A compiled APK stores res/xml as binary AXML (fixture: aapt2 output of the dast-sample-app NSC). */
    @Test
    void binaryNscFromCompiledApkIsDecoded() throws Exception {
        Path root = tmp.resolve("apk");
        Path res = Files.createDirectories(root.resolve("res/xml"));
        try (var in = getClass().getResourceAsStream("/axml/network_security_config.xml")) {
            Files.copy(in, res.resolve("network_security_config.xml"));
        }
        Files.write(res.resolve("broken.xml"), new byte[]{3, 0, 8, 0, 1}); // truncated AXML: skipped, not fatal
        var extraction = new ApkExtractor.ExtractionResult(root, root.resolve("AndroidManifest.xml"),
                List.of(), List.of(), root.resolve("res"), null);
        try (SqliteStore store = new SqliteStore(tmp.resolve("bin.sqlite").toString())) {
            JadxIngest.ingestResources(store, extraction);
            String joined = store.getResourceStrings().stream().map(r -> r.get("value"))
                    .reduce("", (a, b) -> a + "\n" + b);
            assertTrue(joined.contains("NSC=trust-anchors-user"), joined);
            assertTrue(joined.contains("NSC=cleartextTrafficPermitted=true"), joined);
            assertTrue(joined.contains("NSC=pin-expiration=2020-01-01"), joined);
            for (String rule : List.of("MASTG-TEST-0286", "MASTG-TEST-0243")) {
                var pattern = AndroidVulnerabilityCatalog.RULES.stream()
                        .filter(r -> r.id().equals(rule)).findFirst().orElseThrow().pattern();
                assertTrue(pattern.matcher(joined).find(), rule);
            }
        }
    }
}
