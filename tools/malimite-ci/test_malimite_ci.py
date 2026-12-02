"""
Unit tests for malimite_ci.py.

Network calls are mocked at urllib.request.urlopen, so these run without a live
malimite-web server. The end-to-end smoke test against a real server (verified
manually during development against the dvba_v1.1.0.apk sample — 51 findings,
7 HIGH, --fail-on HIGH correctly exits 1) is not automated here since it needs
Ghidra/JADX and a running service; see tools/malimite-ci/README.md.
"""
import io
import json
import os
import signal
import sys
import threading
import http.server
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import malimite_ci  # noqa: E402


def _vuln(severity, status="open", effective_severity=None):
    return {
        "id": 1, "rule_id": "MASTG-TEST-0000", "title": "t",
        "severity": severity, "status": status,
        "effective_severity": effective_severity,
    }


class SeverityGateTests(unittest.TestCase):
    """Pure-function tests for the severity-gating logic — no network involved."""

    def test_active_findings_excludes_false_positive_and_fixed(self):
        vulns = [_vuln("HIGH", "open"), _vuln("HIGH", "false_positive"), _vuln("HIGH", "fixed")]
        active = malimite_ci.active_findings(vulns)
        self.assertEqual(len(active), 1)

    def test_active_findings_keeps_accepted_risk(self):
        # accepted_risk is reviewed but not suppressed — matches VulnerabilityRecord.isSuppressed()
        vulns = [_vuln("HIGH", "accepted_risk")]
        self.assertEqual(len(malimite_ci.active_findings(vulns)), 1)

    def test_fail_on_high_trips_on_high(self):
        self.assertTrue(malimite_ci.should_fail([_vuln("HIGH")], "HIGH"))

    def test_fail_on_high_does_not_trip_on_medium(self):
        self.assertFalse(malimite_ci.should_fail([_vuln("MEDIUM")], "HIGH"))

    def test_fail_on_medium_trips_on_medium(self):
        self.assertTrue(malimite_ci.should_fail([_vuln("MEDIUM")], "MEDIUM"))

    def test_fail_on_low_trips_on_any_finding(self):
        self.assertTrue(malimite_ci.should_fail([_vuln("INFO")], "LOW"))
        self.assertTrue(malimite_ci.should_fail([_vuln("LOW")], "LOW"))

    def test_fail_on_none_never_trips(self):
        self.assertFalse(malimite_ci.should_fail([_vuln("CRITICAL")], "NONE"))

    def test_critical_counts_as_high(self):
        self.assertTrue(malimite_ci.should_fail([_vuln("CRITICAL")], "HIGH"))

    def test_no_findings_never_trips(self):
        self.assertFalse(malimite_ci.should_fail([], "LOW"))

    def test_effective_severity_overrides_original(self):
        # a reviewer downgraded HIGH to LOW via triage — the gate must honor that.
        downgraded = _vuln("HIGH", "open", effective_severity="LOW")
        self.assertFalse(malimite_ci.should_fail([downgraded], "HIGH"))

    def test_effective_severity_can_escalate(self):
        escalated = _vuln("MEDIUM", "open", effective_severity="HIGH")
        self.assertTrue(malimite_ci.should_fail([escalated], "HIGH"))

    def test_severity_counts_aggregates_correctly(self):
        vulns = [_vuln("HIGH"), _vuln("HIGH"), _vuln("MEDIUM")]
        counts = malimite_ci.severity_counts(vulns)
        self.assertEqual(counts, {"HIGH": 2, "MEDIUM": 1})


def _http_response(payload: dict, status: int = 200) -> MagicMock:
    resp = MagicMock()
    resp.read.return_value = json.dumps(payload).encode("utf-8")
    resp.__enter__.return_value = resp
    resp.__exit__.return_value = False
    return resp


class CiMetadataDetectionTests(unittest.TestCase):
    """detect_ci_metadata() reads well-known CI env vars; always run with a clean environment
    so one CI system's vars (e.g. this very GitHub Actions job) don't leak into assertions
    about a different system."""

    def _run_detect(self, env: dict) -> dict:
        with patch.dict(os.environ, env, clear=True):
            return malimite_ci.detect_ci_metadata()

    def test_detects_nothing_outside_any_known_ci(self):
        self.assertEqual(self._run_detect({}), {})

    def test_detects_bitbucket_pipelines(self):
        detected = self._run_detect({
            "BITBUCKET_BUILD_NUMBER": "42",
            "BITBUCKET_REPO_FULL_NAME": "myorg/myapp",
            "BITBUCKET_COMMIT": "abc1234",
        })
        self.assertEqual(detected["ci_pipeline_url"],
                         "https://bitbucket.org/myorg/myapp/pipelines/results/42")
        self.assertEqual(detected["ci_commit_sha"], "abc1234")
        self.assertEqual(detected["ci_triggered_by"], "bitbucket-pipelines")

    def test_detects_jenkins(self):
        detected = self._run_detect({
            "JENKINS_URL": "https://jenkins.internal/",
            "BUILD_URL": "https://jenkins.internal/job/myapp/42/",
            "GIT_COMMIT": "deadbeef",
        })
        self.assertEqual(detected["ci_pipeline_url"], "https://jenkins.internal/job/myapp/42/")
        self.assertEqual(detected["ci_commit_sha"], "deadbeef")
        self.assertEqual(detected["ci_triggered_by"], "jenkins")

    def test_detects_github_actions(self):
        detected = self._run_detect({
            "GITHUB_ACTIONS": "true",
            "GITHUB_SERVER_URL": "https://github.com",
            "GITHUB_REPOSITORY": "myorg/myapp",
            "GITHUB_RUN_ID": "99",
            "GITHUB_SHA": "cafef00d",
        })
        self.assertEqual(detected["ci_pipeline_url"], "https://github.com/myorg/myapp/actions/runs/99")
        self.assertEqual(detected["ci_commit_sha"], "cafef00d")
        self.assertEqual(detected["ci_triggered_by"], "github-actions")

    def test_bitbucket_takes_priority_when_somehow_both_present(self):
        detected = self._run_detect({
            "BITBUCKET_BUILD_NUMBER": "1", "BITBUCKET_REPO_FULL_NAME": "a/b",
            "JENKINS_URL": "https://jenkins.internal/",
        })
        self.assertEqual(detected["ci_triggered_by"], "bitbucket-pipelines")

    def test_explicit_flags_override_autodetection_in_main(self):
        """--ci-* flags win over env-var auto-detection — covers the operator-override path."""
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as f:
            f.write(b"x")
            apk_path = f.name
        try:
            mock = MagicMock(side_effect=[
                _http_response({"scan_id": "s1"}),
                _http_response({"state": "done"}),
                _http_response([]),
            ])
            env = {"BITBUCKET_BUILD_NUMBER": "1", "BITBUCKET_REPO_FULL_NAME": "a/b"}
            with patch.dict(os.environ, env, clear=True), patch("urllib.request.urlopen", mock):
                malimite_ci.main([
                    "--url", "http://x", "--api-key", "k", "--file", apk_path,
                    "--fail-on", "HIGH", "--ci-triggered-by", "manual-override",
                ])
            # inspect the multipart body of the upload (first) call for the overridden value
            upload_call = mock.call_args_list[0]
            request_obj = upload_call.args[0]
            body = request_obj.data
            self.assertIn(b"manual-override", body)
            self.assertNotIn(b"bitbucket-pipelines", body)
        finally:
            Path(apk_path).unlink(missing_ok=True)

    def test_no_ci_autodetect_flag_suppresses_detection(self):
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as f:
            f.write(b"x")
            apk_path = f.name
        try:
            mock = MagicMock(side_effect=[
                _http_response({"scan_id": "s1"}),
                _http_response({"state": "done"}),
                _http_response([]),
            ])
            env = {"BITBUCKET_BUILD_NUMBER": "1", "BITBUCKET_REPO_FULL_NAME": "a/b"}
            with patch.dict(os.environ, env, clear=True), patch("urllib.request.urlopen", mock):
                malimite_ci.main([
                    "--url", "http://x", "--api-key", "k", "--file", apk_path,
                    "--fail-on", "HIGH", "--no-ci-autodetect",
                ])
            upload_call = mock.call_args_list[0]
            body = upload_call.args[0].data
            self.assertNotIn(b"bitbucket-pipelines", body)
        finally:
            Path(apk_path).unlink(missing_ok=True)


class HttpFlowTests(unittest.TestCase):
    """Tests the upload -> poll -> fetch flow with urlopen mocked."""

    def _temp_apk(self) -> str:
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as f:
            f.write(b"fake-apk-bytes")
            return f.name

    def test_upload_scan_returns_scan_id(self):
        apk_path = self._temp_apk()
        try:
            with patch("urllib.request.urlopen", return_value=_http_response({"scan_id": "abc123"})):
                scan_id = malimite_ci.upload_scan(
                    "http://x", "key", apk_path,
                    llm_enabled=False, assessment_enabled=True, timeout=5)
            self.assertEqual(scan_id, "abc123")
        finally:
            Path(apk_path).unlink(missing_ok=True)

    def test_upload_scan_missing_scan_id_raises(self):
        apk_path = self._temp_apk()
        try:
            with patch("urllib.request.urlopen", return_value=_http_response({})):
                with self.assertRaises(malimite_ci.MalimiteCiError) as cm:
                    malimite_ci.upload_scan("http://x", "key", apk_path, False, True, 5)
            self.assertEqual(cm.exception.exit_code, 3)
        finally:
            Path(apk_path).unlink(missing_ok=True)

    def test_poll_scan_returns_on_done(self):
        with patch("urllib.request.urlopen",
                    return_value=_http_response({"state": "done", "exit_code": 0})):
            detail = malimite_ci.poll_scan("http://x", "key", "s1", poll_interval=0.01, overall_timeout=5)
        self.assertEqual(detail["state"], "done")

    def test_poll_scan_raises_on_error_state(self):
        with patch("urllib.request.urlopen",
                    return_value=_http_response({"state": "error", "exit_code": 1})):
            with self.assertRaises(malimite_ci.MalimiteCiError) as cm:
                malimite_ci.poll_scan("http://x", "key", "s1", poll_interval=0.01, overall_timeout=5)
        self.assertEqual(cm.exception.exit_code, 4)

    def test_poll_scan_raises_on_timeout(self):
        with patch("urllib.request.urlopen",
                    return_value=_http_response({"state": "running"})):
            with self.assertRaises(malimite_ci.MalimiteCiError) as cm:
                malimite_ci.poll_scan("http://x", "key", "s1", poll_interval=0.01, overall_timeout=0.05)
        self.assertEqual(cm.exception.exit_code, 4)

    def test_fetch_vulnerabilities_returns_list(self):
        with patch("urllib.request.urlopen", return_value=_http_response([_vuln("HIGH")])):
            vulns = malimite_ci.fetch_vulnerabilities("http://x", "key", "s1")
        self.assertEqual(len(vulns), 1)

    def test_http_error_raises_with_exit_code_3(self):
        err = urllib.error.HTTPError("http://x", 404, "Not Found", {}, io.BytesIO(b'{"detail":"nope"}'))
        try:
            with patch("urllib.request.urlopen", side_effect=err):
                with self.assertRaises(malimite_ci.MalimiteCiError) as cm:
                    malimite_ci.fetch_vulnerabilities("http://x", "key", "missing-scan")
            self.assertEqual(cm.exception.exit_code, 3)
            self.assertIn("nope", str(cm.exception))
        finally:
            err.close()

    def test_connection_error_raises_with_exit_code_3(self):
        err = urllib.error.URLError("connection refused")
        with patch("urllib.request.urlopen", side_effect=err):
            with self.assertRaises(malimite_ci.MalimiteCiError) as cm:
                malimite_ci.fetch_vulnerabilities("http://x", "key", "s1")
        self.assertEqual(cm.exception.exit_code, 3)


class MainEndToEndTests(unittest.TestCase):
    """Drives main() with urlopen mocked end to end, asserting on the process exit code."""

    def _run_main(self, responses, extra_args):
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as f:
            f.write(b"fake apk bytes")
            apk_path = f.name
        try:
            mock = MagicMock(side_effect=[_http_response(r) for r in responses])
            with patch("urllib.request.urlopen", mock):
                return malimite_ci.main([
                    "--url", "http://x", "--api-key", "k",
                    "--file", apk_path, *extra_args,
                ])
        finally:
            Path(apk_path).unlink(missing_ok=True)

    def test_exits_1_when_fail_on_threshold_met(self):
        code = self._run_main(
            responses=[
                {"scan_id": "s1"},                    # upload
                {"state": "done"},                     # poll
                [_vuln("HIGH")],                       # vulnerabilities
            ],
            extra_args=["--fail-on", "HIGH"],
        )
        self.assertEqual(code, 1)

    def test_exits_0_when_no_finding_meets_threshold(self):
        code = self._run_main(
            responses=[
                {"scan_id": "s1"},
                {"state": "done"},
                [_vuln("LOW")],
            ],
            extra_args=["--fail-on", "HIGH"],
        )
        self.assertEqual(code, 0)

    def test_exits_2_when_file_missing(self):
        code = malimite_ci.main([
            "--url", "http://x", "--api-key", "k",
            "--file", "/does/not/exist.apk", "--fail-on", "HIGH",
        ])
        self.assertEqual(code, 2)

    def test_json_out_written_with_correct_shape(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            json_out = str(Path(tmpdir) / "result.json")
            code = self._run_main(
                responses=[
                    {"scan_id": "s1"},
                    {"state": "done"},
                    [_vuln("HIGH"), _vuln("MEDIUM")],
                ],
                extra_args=["--fail-on", "HIGH", "--json-out", json_out],
            )
            self.assertEqual(code, 1)
            with open(json_out) as f:
                summary = json.load(f)
            self.assertEqual(summary["scan_id"], "s1")
            self.assertEqual(summary["verdict"], "fail")
            self.assertEqual(summary["severity_counts"], {"HIGH": 1, "MEDIUM": 1})


class SlackPayloadTests(unittest.TestCase):
    """build_slack_payload() — pure function, no network."""

    def test_payload_includes_fail_verdict(self):
        payload = malimite_ci.build_slack_payload(
            "scan-123", "http://x/#/scan/scan-123", "app.apk", "HIGH", True,
            {"HIGH": 2}, 2)
        text = json.dumps(payload)
        self.assertIn("FAIL", text)
        self.assertIn("app.apk", text)
        self.assertIn("scan-123"[:8], text)

    def test_payload_includes_pass_verdict(self):
        payload = malimite_ci.build_slack_payload(
            "scan-123", "http://x/#/scan/scan-123", "app.apk", "HIGH", False,
            {}, 0)
        text = json.dumps(payload)
        self.assertIn("pass", text)
        self.assertIn("No active findings", text)

    def test_payload_includes_ci_context_when_present(self):
        payload = malimite_ci.build_slack_payload(
            "scan-123", "http://x/#/scan/scan-123", "app.apk", "HIGH", False, {}, 0,
            ci_pipeline_url="https://bitbucket.org/org/repo/pipelines/results/42",
            ci_triggered_by="bitbucket-pipelines")
        text = json.dumps(payload)
        self.assertIn("Pipeline run", text)
        self.assertIn("bitbucket-pipelines", text)

    def test_long_filename_does_not_exceed_slacks_150_char_header_limit(self):
        """Slack's header block REJECTS the entire message (not just truncates) if its
        plain_text exceeds 150 chars — a long APK/IPA filename must not silently drop the
        notification, which is the one thing this feature exists to guarantee."""
        long_filename = "a" * 140 + ".apk"
        payload = malimite_ci.build_slack_payload(
            "scan-123", "http://x/#/scan/scan-123", long_filename, "HIGH", False, {}, 0)
        header_text = payload["blocks"][0]["text"]["text"]
        self.assertLessEqual(len(header_text), 150)

    def test_payload_omits_ci_context_when_absent(self):
        payload = malimite_ci.build_slack_payload(
            "scan-123", "http://x/#/scan/scan-123", "app.apk", "HIGH", False, {}, 0)
        text = json.dumps(payload)
        self.assertNotIn("Pipeline run", text)
        self.assertNotIn("Triggered by", text)


class SlackDeliveryTests(unittest.TestCase):
    """send_slack_notification() network behavior — the critical property under test is that a
    delivery failure NEVER raises or otherwise propagates into the caller's exit code; it is
    always best-effort."""

    def test_successful_post_sends_expected_body(self):
        seen = {}

        def fake_urlopen(req, timeout=None):
            seen["url"] = req.full_url
            seen["body"] = json.loads(req.data)
            seen["content_type"] = req.headers.get("Content-type")
            return _http_response({"ok": True})

        with patch("urllib.request.urlopen", fake_urlopen):
            malimite_ci.send_slack_notification("https://hooks.slack.com/services/x", {"blocks": []})

        self.assertEqual(seen["url"], "https://hooks.slack.com/services/x")
        self.assertEqual(seen["body"], {"blocks": []})
        self.assertEqual(seen["content_type"], "application/json")

    def test_http_error_does_not_raise(self):
        err = urllib.error.HTTPError("https://hooks.slack.com/x", 404, "Not Found", {}, io.BytesIO(b"no_service"))
        try:
            with patch("urllib.request.urlopen", side_effect=err):
                malimite_ci.send_slack_notification("https://hooks.slack.com/services/x", {"blocks": []})
            # reaching here without an exception is the assertion
        finally:
            err.close()

    def test_connection_error_does_not_raise(self):
        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("refused")):
            malimite_ci.send_slack_notification("https://hooks.slack.com/services/x", {"blocks": []})
            # reaching here without an exception is the assertion


class SlackIntegrationInMainTests(unittest.TestCase):
    """Exercises --slack-webhook-url end to end through main(), confirming the single most
    important property: a Slack delivery failure must never change the process exit code — the
    --fail-on verdict computed from the scan itself is the only thing allowed to do that."""

    def _run_main_with_slack(self, scan_responses, slack_urlopen_side_effect, extra_args):
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as f:
            f.write(b"fake apk bytes")
            apk_path = f.name
        try:
            scan_mocks = [_http_response(r) for r in scan_responses]
            call_count = {"n": 0}

            def urlopen_router(req, timeout=None):
                call_count["n"] += 1
                if call_count["n"] <= len(scan_mocks):
                    return scan_mocks[call_count["n"] - 1]
                # the call after all scan-flow calls is the Slack POST
                if callable(slack_urlopen_side_effect):
                    return slack_urlopen_side_effect(req)
                raise slack_urlopen_side_effect

            with patch("urllib.request.urlopen", urlopen_router):
                return malimite_ci.main([
                    "--url", "http://x", "--api-key", "k", "--file", apk_path,
                    "--slack-webhook-url", "https://hooks.slack.com/services/x", *extra_args,
                ])
        finally:
            Path(apk_path).unlink(missing_ok=True)

    def test_slack_delivery_failure_does_not_change_a_passing_exit_code(self):
        code = self._run_main_with_slack(
            scan_responses=[{"scan_id": "s1"}, {"state": "done"}, [_vuln("LOW")]],
            slack_urlopen_side_effect=urllib.error.URLError("slack is down"),
            extra_args=["--fail-on", "HIGH"],
        )
        self.assertEqual(code, 0)

    def test_slack_delivery_failure_does_not_change_a_failing_exit_code(self):
        code = self._run_main_with_slack(
            scan_responses=[{"scan_id": "s1"}, {"state": "done"}, [_vuln("HIGH")]],
            slack_urlopen_side_effect=urllib.error.URLError("slack is down"),
            extra_args=["--fail-on", "HIGH"],
        )
        self.assertEqual(code, 1)

    def test_slack_is_notified_even_when_fail_on_is_none(self):
        """The core scenario this feature exists for: monitoring mode (--fail-on NONE) still
        gets the security team a notification for every scan, pass or fail."""
        notified = {}

        def capture(req):
            notified["body"] = json.loads(req.data)
            return _http_response({"ok": True})

        code = self._run_main_with_slack(
            scan_responses=[{"scan_id": "s1"}, {"state": "done"}, [_vuln("HIGH")]],
            slack_urlopen_side_effect=capture,
            extra_args=["--fail-on", "NONE"],
        )
        self.assertEqual(code, 0)   # NONE never fails the build
        self.assertIn("blocks", notified["body"])   # but Slack was still notified

    def test_no_slack_call_when_webhook_url_not_set(self):
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as f:
            f.write(b"fake apk bytes")
            apk_path = f.name
        try:
            mock = MagicMock(side_effect=[
                _http_response({"scan_id": "s1"}),
                _http_response({"state": "done"}),
                _http_response([_vuln("LOW")]),
            ])
            with patch("urllib.request.urlopen", mock):
                malimite_ci.main(["--url", "http://x", "--api-key", "k", "--file", apk_path,
                                  "--fail-on", "HIGH"])
            self.assertEqual(mock.call_count, 3)   # upload, poll, vulnerabilities — no 4th (Slack) call
        finally:
            Path(apk_path).unlink(missing_ok=True)


# ── dynamic gate ───────────────────────────────────────────────────────────────

PROBES = [
    {"id": "android.crypto.cipher-trace", "rules": ["MASTG-TEST-0221", "MASTG-TEST-0232"]},
    {"id": "android.detect.root-frida", "rules": ["MASTG-TEST-0324", "MASTG-TEST-0324b"]},
    {"id": "android.storage.prefs-write", "rules": ["MASTG-TEST-0287"]},
]


def _finding(rule, severity="HIGH", status="open", dyn_verdict=None, dyn_session_id=None, **kw):
    return dict(_vuln(severity, status, kw.pop("effective_severity", None)), rule_id=rule,
                dyn_verdict=dyn_verdict, dyn_session_id=dyn_session_id, **kw)


class DynamicPureTests(unittest.TestCase):
    def test_findings_preset_matches_open_rules(self):
        vulns = [_finding("MASTG-TEST-0232"), _finding("MASTG-TEST-0287", status="false_positive")]
        self.assertEqual(malimite_ci.select_probes(PROBES, "findings", vulns), ["android.crypto.cipher-trace"])

    def test_findings_preset_strips_dyn_prefix(self):
        self.assertEqual(malimite_ci.select_probes(PROBES, "findings", [_finding("DYN-MASTG-TEST-0287")]),
                         ["android.storage.prefs-write"])

    def test_findings_preset_keeps_letter_suffix(self):
        # 0324b is its own rule: a probe that only names 0324 must not be picked for it
        probes = [{"id": "base-only", "rules": ["MASTG-TEST-0324"]}]
        self.assertEqual(malimite_ci.select_probes(probes, "findings", [_finding("MASTG-TEST-0324b")]), [])
        self.assertEqual(malimite_ci.select_probes(PROBES, "findings", [_finding("MASTG-TEST-0324b")]),
                         ["android.detect.root-frida"])

    def test_all_preset(self):
        self.assertEqual(len(malimite_ci.select_probes(PROBES, "all", [])), 3)

    def test_pick_device_skips_busy(self):
        devs = [{"device_id": "a", "busy_session_id": "x"}, {"device_id": "b", "busy_session_id": None}]
        self.assertEqual(malimite_ci.pick_device(devs), "b")

    def test_pick_device_none_ready(self):
        for devs in ([], [{"device_id": "a", "busy_session_id": "x"}]):
            with self.assertRaises(malimite_ci.MalimiteCiError) as cm:
                malimite_ci.pick_device(devs)
            self.assertEqual(cm.exception.exit_code, 5)

    def test_confirmed_high_fails_at_high(self):
        v = [_finding("R", "HIGH", dyn_verdict="CONFIRMED", dyn_session_id="s")]
        self.assertEqual(len(malimite_ci.confirmed_failures(v, "s", "HIGH")), 1)

    def test_confirmed_critical_fails_at_high_medium_below_does_not(self):
        v = [_finding("R1", "CRITICAL", dyn_verdict="CONFIRMED", dyn_session_id="s"),
             _finding("R2", "MEDIUM", dyn_verdict="CONFIRMED", dyn_session_id="s")]
        self.assertEqual([f["rule_id"] for f in malimite_ci.confirmed_failures(v, "s", "HIGH")], ["R1"])
        self.assertEqual(len(malimite_ci.confirmed_failures(v, "s", "MEDIUM")), 2)

    def test_refuted_and_inconclusive_never_fail(self):
        v = [_finding("R", "CRITICAL", dyn_verdict=verdict, dyn_session_id="s")
             for verdict in ("REFUTED", "INCONCLUSIVE", "NOT_REPRODUCED", None)]
        self.assertEqual(malimite_ci.confirmed_failures(v, "s", "INFO"), [])

    def test_threshold_none_never_fails(self):
        v = [_finding("R", "CRITICAL", dyn_verdict="CONFIRMED", dyn_session_id="s")]
        self.assertEqual(malimite_ci.confirmed_failures(v, "s", "NONE"), [])

    def test_other_session_and_suppressed_ignored(self):
        v = [_finding("R", "HIGH", dyn_verdict="CONFIRMED", dyn_session_id="older"),
             _finding("R", "HIGH", status="false_positive", dyn_verdict="CONFIRMED", dyn_session_id="s")]
        self.assertEqual(malimite_ci.confirmed_failures(v, "s", "LOW"), [])

    def test_effective_severity_is_used(self):
        v = [_finding("R", "HIGH", dyn_verdict="CONFIRMED", dyn_session_id="s", effective_severity="LOW")]
        self.assertEqual(malimite_ci.confirmed_failures(v, "s", "HIGH"), [])


class FakeServer:
    """Routes urlopen calls by (method, path) for the dynamic flow. Records every request."""

    def __init__(self, vulns_before, vulns_after, verdicts, session_states=("preparing", "running", "done"),
                 devices=None, create_error=None, sessions_list=(), stop_failures=0, session_error=None):
        self.requests = []
        self.sessions_list = list(sessions_list)
        self.stop_failures = stop_failures
        self.session_error = session_error
        self.vulns = [vulns_before, vulns_after]
        self.verdicts = verdicts
        self.states = list(session_states)
        self.devices = devices if devices is not None else [{"device_id": "r1:emu", "busy_session_id": None}]
        self.create_error = create_error

    def __call__(self, req, timeout=None):
        method, path = req.get_method(), req.full_url.split("http://x", 1)[1]
        body = json.loads(req.data) if req.data and method == "POST" and "dynamic" in path else None
        self.requests.append((method, path, body))
        if path == "/api/v1/scans" and method == "POST":
            return _http_response({"scan_id": "s1"})
        if path == "/api/v1/scans/s1":
            return _http_response({"state": "done"})
        if path == "/api/v1/scans/s1/vulnerabilities":
            return _http_response(self.vulns.pop(0) if len(self.vulns) > 1 else self.vulns[0])
        if path == "/api/v1/dynamic/probes":
            return _http_response(PROBES)
        if path == "/api/v1/dynamic/devices":
            return _http_response(self.devices)
        if path == "/api/v1/scans/s1/dynamic/sessions" and method == "POST":
            if self.create_error == "timeout":
                raise TimeoutError("timed out")
            if self.create_error:
                code, detail = self.create_error
                raise urllib.error.HTTPError(req.full_url, code, "err", {},
                                             io.BytesIO(json.dumps({"detail": detail}).encode()))
            return _http_response({"session_id": "d1", "state": "created"})
        if path == "/api/v1/scans/s1/dynamic/sessions" and method == "GET":
            return _http_response(self.sessions_list)
        if path == "/api/v1/scans/s1/dynamic/sessions/d1":
            state = self.states.pop(0) if len(self.states) > 1 else self.states[0]
            if state == "POLL_FAIL":
                raise urllib.error.URLError("connection reset")
            if state == "SIGTERM":  # the CI runner cancels the job while the session is running
                os.kill(os.getpid(), signal.SIGTERM)
                state = "running"
            return _http_response({"session_id": "d1", "state": state, "error": self.session_error})
        if path.endswith("/stop"):
            if self.stop_failures:
                self.stop_failures -= 1
                raise urllib.error.URLError("connection refused")
            return _http_response({"session_id": path.split("/")[-2], "state": "stopping"})
        if path == "/api/v1/scans/s1/dynamic/sessions/d1/finalize":
            return _http_response({"session_id": "d1", "verdicts": self.verdicts,
                                   "verdict_counts": {"CONFIRMED": 1}})
        raise AssertionError(f"unexpected request {method} {path}")


class DynamicMainTests(unittest.TestCase):
    BASE = ["--dynamic", "--consent-reference", "SEC-123", "--duration", "0", "--poll-interval", "0.001",
            "--fail-on", "NONE"]

    def _run(self, server, extra):
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as f:
            f.write(b"x")
            apk = f.name
        try:
            with patch("urllib.request.urlopen", server), patch("sys.stdout", new_callable=io.StringIO) as out, \
                    patch("sys.stderr", new_callable=io.StringIO) as err:
                code = malimite_ci.main(["--url", "http://x", "--file", apk, "--no-ci-autodetect", *extra])
            return code, out.getvalue(), err.getvalue()
        finally:
            Path(apk).unlink(missing_ok=True)

    def _server(self, verdict="CONFIRMED", severity="HIGH", **kw):
        return FakeServer(
            vulns_before=[_finding("MASTG-TEST-0232", severity)],
            vulns_after=[_finding("MASTG-TEST-0232", severity, dyn_verdict=verdict, dyn_session_id="d1")],
            verdicts=[{"rule_id": "MASTG-TEST-0232", "verdict": verdict, "confidence": "HIGH"}], **kw)

    def test_consent_reference_required(self):
        server = self._server()
        for ref in ([], ["--consent-reference", "  "]):
            code, _, err = self._run(server, ["--dynamic", *ref])
            self.assertEqual(code, 2)
            self.assertIn("human must have authorized", err)
        self.assertEqual(server.requests, [])  # refused before any upload

    def test_probes_and_preset_are_exclusive(self):
        with patch("sys.stderr", new_callable=io.StringIO), self.assertRaises(SystemExit) as cm:
            malimite_ci.build_arg_parser().parse_args(
                ["--url", "u", "--file", "f", "--probes", "a", "--probe-preset", "all"])
        self.assertEqual(cm.exception.code, 2)

    def test_confirmed_high_fails_at_high(self):
        server = self._server()
        code, out, _ = self._run(server, [*self.BASE, "--fail-on-confirmed", "HIGH"])
        self.assertEqual(code, 1)
        self.assertIn("MASTG-TEST-0232", out)
        self.assertIn("not proof", out)
        create = next(b for m, p, b in server.requests if p.endswith("/dynamic/sessions") and m == "POST")
        self.assertEqual(create["consent"], {"accepted": True, "statement_version": "2026-11", "scope_note": "SEC-123"})
        self.assertEqual(create["device_id"], "r1:emu")
        self.assertEqual(create["probes"], [{"id": "android.crypto.cipher-trace"}])  # findings preset
        self.assertFalse(create["options"]["capture_traffic"])
        paths = [p for _, p, _ in server.requests]
        self.assertLess(paths.index("/api/v1/scans/s1/dynamic/sessions/d1/stop"),
                        paths.index("/api/v1/scans/s1/dynamic/sessions/d1/finalize"))

    def test_confirmed_medium_passes_at_high(self):
        code, _, _ = self._run(self._server(severity="MEDIUM"), [*self.BASE, "--fail-on-confirmed", "HIGH"])
        self.assertEqual(code, 0)

    def test_refuted_and_inconclusive_pass(self):
        for verdict in ("REFUTED", "INCONCLUSIVE"):
            code, out, _ = self._run(self._server(verdict=verdict), [*self.BASE, "--fail-on-confirmed", "INFO"])
            self.assertEqual(code, 0, verdict)
            self.assertIn(verdict, out)

    def test_explicit_probes_device_and_capture(self):
        server = self._server()
        code, _, _ = self._run(server, [*self.BASE, "--probes", "a.b, c.d", "--device", "r9:dev",
                                        "--capture-traffic"])
        self.assertEqual(code, 0)
        create = next(b for m, p, b in server.requests if p.endswith("/dynamic/sessions") and m == "POST")
        self.assertEqual(create["probes"], [{"id": "a.b"}, {"id": "c.d"}])
        self.assertEqual(create["device_id"], "r9:dev")
        self.assertTrue(create["options"]["capture_traffic"])
        self.assertNotIn("/api/v1/dynamic/devices", [p for _, p, _ in server.requests])

    def test_json_out_has_dynamic_summary(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            out_path = str(Path(d) / "r.json")
            code, _, _ = self._run(self._server(), [*self.BASE, "--fail-on-confirmed", "HIGH", "--json-out", out_path])
            with open(out_path) as f:
                summary = json.load(f)
        self.assertEqual(code, 1)
        self.assertEqual(summary["verdict"], "pass")          # static gate, --fail-on NONE
        self.assertEqual(summary["overall_verdict"], "fail")
        dyn = summary["dynamic"]
        self.assertEqual(dyn["verdict"], "fail")
        self.assertEqual(dyn["consent_reference"], "SEC-123")
        self.assertEqual(dyn["verdicts"], [{"rule_id": "MASTG-TEST-0232", "verdict": "CONFIRMED", "confidence": "HIGH"}])
        self.assertIn("not proof", dyn["note"])

    def test_409_device_busy_exits_5(self):
        server = self._server(create_error=(409, "The device is busy with session abc"))
        code, _, err = self._run(server, [*self.BASE, "--fail-on-confirmed", "HIGH"])
        self.assertEqual(code, 5)
        self.assertIn("409", err)
        self.assertIn("busy", err)

    def test_no_ready_device_exits_5(self):
        code, _, err = self._run(self._server(devices=[]), self.BASE)
        self.assertEqual(code, 5)
        self.assertIn("no ready device", err)

    def test_preset_with_no_match_exits_5(self):
        server = self._server()
        server.vulns = [[_finding("MASTG-TEST-9999")]] * 2
        code, _, err = self._run(server, self.BASE)
        self.assertEqual(code, 5)
        self.assertIn("no probe selected", err)

    def test_session_aborted_before_running_exits_5_and_stops(self):
        server = self._server(session_states=("preparing", "aborted"))
        code, _, err = self._run(server, self.BASE)
        self.assertEqual(code, 5)
        self.assertIn("aborted", err)
        self.assertNotIn("/api/v1/scans/s1/dynamic/sessions/d1/finalize", [p for _, p, _ in server.requests])

    def test_session_never_running_times_out_and_is_stopped(self):
        server = self._server(session_states=("preparing",))
        code, _, err = self._run(server, [*self.BASE, "--session-timeout", "0.01"])
        self.assertEqual(code, 5)
        self.assertIn("still 'preparing'", err)
        self.assertIn("/api/v1/scans/s1/dynamic/sessions/d1/stop", [p for _, p, _ in server.requests])

    # ── review fixes ──

    def _stops(self, server):
        return [p for m, p, _ in server.requests if p.endswith("/stop")]

    def test_session_error_state_is_finalized_but_exits_5(self):
        import tempfile
        server = self._server(session_states=("running", "error"), session_error="APK install failed")
        with tempfile.TemporaryDirectory() as d:
            out_path = str(Path(d) / "r.json")
            code, _, err = self._run(server, [*self.BASE, "--fail-on-confirmed", "HIGH", "--json-out", out_path])
            with open(out_path) as f:
                summary = json.load(f)
        self.assertEqual(code, 5)
        self.assertIn("APK install failed", err)
        self.assertIn("/api/v1/scans/s1/dynamic/sessions/d1/finalize", [p for _, p, _ in server.requests])
        self.assertEqual(summary["dynamic"]["verdict"], "error")
        self.assertEqual(summary["dynamic"]["state"], "error")
        self.assertEqual(summary["overall_verdict"], "error")

    def test_json_out_written_on_dynamic_failure_with_static_verdict(self):
        import tempfile
        server = self._server(create_error=(409, "busy"))
        with tempfile.TemporaryDirectory() as d:
            out_path = str(Path(d) / "r.json")
            code, _, _ = self._run(server, ["--dynamic", "--consent-reference", "SEC-1", "--duration", "0",
                                            "--poll-interval", "0.001", "--fail-on", "HIGH", "--json-out", out_path])
            with open(out_path) as f:
                summary = json.load(f)
        self.assertEqual(code, 5)
        self.assertEqual(summary["verdict"], "fail")          # the HIGH static finding, still visible
        self.assertEqual(summary["overall_verdict"], "error")
        self.assertEqual(summary["dynamic"]["verdict"], "error")
        self.assertIn("409", summary["dynamic"]["error"])

    def test_create_failure_stops_orphan_session_of_this_run(self):
        import time as _t
        now = int(_t.time())
        mine = {"session_id": "orphan", "device_id": "r1:emu", "state": "preparing", "created_at": now,
                "consent": {"scope_note": "SEC-123"}}
        others = [dict(mine, session_id="other-device", device_id="r2:emu"),
                  dict(mine, session_id="other-ref", consent={"scope_note": "SOMEONE-ELSE"}),
                  dict(mine, session_id="finished", state="done"),
                  dict(mine, session_id="old", created_at=now - 3600)]
        server = self._server(create_error="timeout", sessions_list=[mine, *others])
        code, _, err = self._run(server, self.BASE)
        self.assertEqual(code, 5)
        self.assertIn("network error", err)
        self.assertEqual(self._stops(server), ["/api/v1/scans/s1/dynamic/sessions/orphan/stop"])

    def test_sigterm_stops_the_session(self):
        server = self._server(session_states=("SIGTERM", "running"))
        old = signal.getsignal(signal.SIGTERM)
        orig_sleep = malimite_ci.time.sleep
        with patch.object(malimite_ci.time, "sleep", lambda s: orig_sleep(min(s, 0.01))):
            code, _, err = self._run(server, [*self.BASE, "--duration", "30"])
        self.assertEqual(code, 5)
        self.assertIn("SIGTERM", err)
        self.assertEqual(self._stops(server), ["/api/v1/scans/s1/dynamic/sessions/d1/stop"])
        self.assertNotIn("/api/v1/scans/s1/dynamic/sessions/d1/finalize", [p for _, p, _ in server.requests])
        self.assertIs(signal.getsignal(signal.SIGTERM), old)  # handler restored

    def test_transient_poll_failures_and_device_lost_are_tolerated(self):
        server = self._server(session_states=("POLL_FAIL", "POLL_FAIL", "device_lost", "running", "POLL_FAIL",
                                              "done"))
        code, _, _ = self._run(server, [*self.BASE, "--fail-on-confirmed", "HIGH"])
        self.assertEqual(code, 1)

    def test_three_poll_failures_in_a_row_give_up(self):
        server = self._server(session_states=("POLL_FAIL",))
        code, _, err = self._run(server, self.BASE)
        self.assertEqual(code, 5)
        self.assertIn("connection reset", err)

    def test_stop_is_retried_after_failure(self):
        server = self._server(session_states=("aborted",), stop_failures=2)
        code, _, _ = self._run(server, self.BASE)
        self.assertEqual(code, 5)
        self.assertEqual(len(self._stops(server)), 3)

    def test_non_list_vulnerabilities_after_finalize_exits_5(self):
        server = self._server()
        server.vulns = [[_finding("MASTG-TEST-0232")], {"detail": "odd"}]
        code, _, err = self._run(server, [*self.BASE, "--fail-on-confirmed", "HIGH"])
        self.assertEqual(code, 5)
        self.assertIn("response shape", err)

    def test_more_than_12_probes_refused_before_create(self):
        server = self._server()
        many = ",".join(f"p{i}" for i in range(13))
        code, _, err = self._run(server, [*self.BASE, "--probes", many])
        self.assertEqual(code, 5)
        self.assertIn("at most 12", err)
        self.assertFalse([p for m, p, _ in server.requests if m == "POST" and p.endswith("/dynamic/sessions")])


class StallingServerTests(unittest.TestCase):
    """A real local HTTP server that sends headers and then stalls: the read times out inside resp.read(),
    which raised a bare TimeoutError before (traceback, exit 1 = "gate tripped")."""

    def test_read_timeout_is_a_network_error(self):
        release = threading.Event()

        class Stall(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "100")
                self.end_headers()
                self.wfile.flush()
                release.wait(5)

            def log_message(self, *a):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Stall)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}/x"
            with self.assertRaises(malimite_ci.MalimiteCiError) as cm:
                malimite_ci._request(url, None, timeout=0.3)
            self.assertEqual(cm.exception.exit_code, 3)
            with self.assertRaises(malimite_ci.MalimiteCiError) as cm:
                malimite_ci._dyn_request(url, None, timeout=0.3)
            self.assertEqual(cm.exception.exit_code, 5)
        finally:
            release.set()
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
