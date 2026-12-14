# Offline tests for retry back-off, submission reuse, clearer errors, progress logging and configuration overrides.
import collections
from contextlib import redirect_stdout
from dataclasses import replace
from datetime import datetime, timezone
import io
import json
import os
import sqlite3
import unittest
from unittest.mock import patch

import requests
from urllib3.exceptions import MaxRetryError, NewConnectionError

from joe_falcon import __main__ as cli
from joe_falcon.api import AuthFailed, Rejected, WrongRegion
from joe_falcon.config import Settings
from joe_falcon.worker import COMMENT_GRACE, MAX_SUBMIT_ATTEMPTS, RECONCILE_GRACE, timestamp
# Import the module, not the class, so discovery does not collect WorkflowTest a second time here.
import test_workflow
from test_workflow import DIGEST, FakeCloud, ROOT


class CountingCloud(FakeCloud):
    """FakeCloud that counts calls per path and can mark alerts as detected without quarantine."""
    def __init__(self):
        super().__init__()
        self.calls = collections.Counter()
        self.quarantined = None
        self.token_status = None
        self.refuse_uploads = False
        self.throttle_path = None
        self.stale_bearer = 0
        self.drop_comments = False

    def send(self, request, **kwargs):
        path = request.path_url.split("?")[0]
        self.calls[path] += 1
        if path == "/api/v2/submission/new" and self.refuse_uploads:
            # The connection never opens, so Joe Sandbox cannot have received the file.
            raise requests.ConnectionError(MaxRetryError(None, path, NewConnectionError(None, "Connection refused")))
        if path == "/alerts/entities/alerts/v3" and self.drop_comments:
            # The reply is lost and Falcon never applied the comment.
            raise requests.Timeout
        if path.startswith("/alerts/") and self.stale_bearer:
            # Falcon rejects a token it has already expired.
            self.stale_bearer -= 1
            response = requests.Response()
            response.status_code, response.request = 401, request
            response.raw = io.BytesIO(b'{"errors": [{"code": 401, "message": "access denied"}]}')
            return response
        if path == self.throttle_path:
            response = requests.Response()
            response.status_code, response.request = 429, request
            response.headers["Retry-After"] = "120"
            response.raw = io.BytesIO(b"{}")
            return response
        if path == "/oauth2/token" and self.token_status:
            response = requests.Response()
            response.status_code, response.request = self.token_status, request
            response.headers["X-Cs-Region"] = "US-2"
            response.raw = io.BytesIO(b"{}")
            return response
        response = super().send(request, **kwargs)
        if path == "/alerts/combined/alerts/v1" and self.quarantined is not None:
            page = json.loads(response.raw.read())
            for alert in page["resources"]:
                alert["pattern_disposition_details"] = {"quarantine_file": self.quarantined}
            response.raw = io.BytesIO(json.dumps(page).encode())
        return response


class ImprovementTest(test_workflow.WorkflowTest):
    def setUp(self):
        super().setUp()
        self.http = CountingCloud()
        for client in (self.falcon, self.sandbox):
            client.http.mount("https://", self.http)

    def phases(self):
        return dict(self.db.execute("SELECT phase, count(*) FROM alerts GROUP BY phase").fetchall())

    def test_joe_rejection_backs_off_per_file_and_then_skips(self):
        self.http.reverser_rejection = "Daily quota exceeded"
        now = 10000
        with patch("joe_falcon.worker.time.time", side_effect=lambda: now):
            self.run_polls(1)
            # Both alerts share the file: one download and one upload, not one per alert.
            self.assertEqual((len(self.http.downloads), len(self.http.posts)), (1, 1))
            self.run_polls(3)
            self.assertEqual((len(self.http.downloads), len(self.http.posts)), (1, 1))
            for _ in range(MAX_SUBMIT_ATTEMPTS - 2):
                now += 3600
                self.run_polls(1)
            with self.assertLogs("joe_falcon.worker", level="ERROR") as final:
                now += 3600
                self.run_polls(1)
            self.assertIn("giving up on its alerts", final.output[0])
        self.assertEqual(len(self.http.posts), MAX_SUBMIT_ATTEMPTS)
        self.assertEqual(self.phases(), {"skipped": 2})
        reason = self.db.execute("SELECT message FROM alerts LIMIT 1").fetchone()[0]
        self.assertIn("rejected the file 5 times", reason)
        self.assertIn("Daily quota exceeded", reason)

    def test_rejection_leaves_in_doubt_uploads_for_review(self):
        self.run_polls(1)
        with self.db:
            self.db.execute("UPDATE alerts SET phase='sending', submission_id=NULL")
        row = self.db.execute("SELECT * FROM alerts WHERE id='alert-1'").fetchone()
        self.worker.refused(row, 0, Rejected("HTTP 400 from Joe Sandbox submission/new"))
        self.assertEqual(dict(self.db.execute("SELECT id, phase FROM alerts")), {"alert-1": "download", "alert-2": "sending"})
        # alert-1 now waits for alert-2's in-doubt upload instead of sending the bytes again.
        self.run_polls(1)
        self.assertEqual(len(self.http.posts), 1)

    def test_failed_submission_is_not_reused_for_a_later_alert(self):
        self.http.submission_status = "canceled"
        self.run_polls()
        self.assertEqual(self.phases(), {"skipped": 2})
        with self.db:
            self.db.execute("INSERT INTO alerts(id,digest,filename,first_seen) VALUES('alert-3',?,'test.txt',0)", (DIGEST,))
        self.http.submission_status = "finished"
        self.run_polls()
        self.assertEqual(len(self.http.posts), 2)
        self.assertEqual(self.db.execute("SELECT phase FROM alerts WHERE id='alert-3'").fetchone()[0], "done")

    def test_unquarantined_file_gets_a_clear_skip_reason(self):
        self.http.quarantined, self.http.file_code = False, 404
        with patch("joe_falcon.worker.time.time", return_value=10000):
            self.run_polls(1)
        self.assertEqual(self.db.execute("SELECT quarantined FROM alerts LIMIT 1").fetchone()[0], 0)
        with patch("joe_falcon.worker.time.time", return_value=20000):
            self.run_polls(1)
        reason = self.db.execute("SELECT message FROM alerts LIMIT 1").fetchone()[0]
        self.assertEqual(reason, "Falcon did not quarantine this file, so it cannot be downloaded for analysis.")

    def test_on_write_detection_submits_the_detected_file_name(self):
        original = self.http.send

        def send(request, **kwargs):
            response = original(request, **kwargs)
            if request.path_url == "/alerts/combined/alerts/v1":
                page = json.loads(response.raw.read())
                for alert in page["resources"]:
                    alert.update(filename="7zG.exe", filepath="\\Device\\HarddiskVolume3\\Program Files\\7-Zip\\7zG.exe",
                                 quarantined_files=[{"sha256": DIGEST.upper(),
                                                     "filename": "\\Device\\HarddiskVolume3\\Users\\a\\Downloads\\invoice.exe"}])
                response.raw = io.BytesIO(json.dumps(page).encode())
            return response
        self.http.send = send
        self.run_polls(1)
        self.assertIn(b'filename="invoice.exe"', self.http.posts[0])
        self.assertIn(b'name="tags[]"\r\n\r\nCrowdStrike Falcon\r\n', self.http.posts[0])
        self.assertEqual({row[0] for row in self.db.execute("SELECT filename FROM alerts")}, {"invoice.exe"})

    def test_missing_file_and_pending_result_are_requested_once_per_file(self):
        self.http.file_code = 404
        self.run_polls(1)
        self.assertEqual(len(self.http.downloads), 1)
        self.http.file_code, self.http.analysis_status = 200, "running"
        self.run_polls(2)
        self.http.calls.clear()
        self.run_polls(1)
        # Two alerts poll the shared submission with one status read and one analysis read.
        self.assertEqual(self.http.calls["/api/v2/submission/info"], 1)
        self.assertEqual(self.http.calls["/api/v2/analysis/info"], 1)

    def test_wrong_region_names_the_tenant_url(self):
        self.http.token_status = 308
        with self.assertRaises(WrongRegion) as caught:
            list(self.falcon.alerts("2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"))
        self.assertIn("https://api.us-2.crowdstrike.com", str(caught.exception))

    def test_credential_failure_is_logged_once_as_an_error(self):
        self.http.token_status = 403
        with self.assertRaises(AuthFailed):
            self.falcon.request("GET", "/samples/entities/samples/v3")
        with self.assertLogs("joe_falcon.worker", level="INFO") as captured:
            self.run_polls(3)
            self.http.token_status = None
            self.run_polls(1)
        errors = [line for line in captured.output if line.startswith("ERROR")]
        self.assertEqual(len(errors), 1)
        self.assertIn("client_id and client_secret", errors[0])
        self.assertTrue(any("discovery recovered" in line for line in captured.output))

    def test_check_connection_reports_each_service(self):
        def session(settings):
            http = requests.Session()
            http.mount("https://", self.http)
            return http
        output = io.StringIO()
        with patch("joe_falcon.api.connection", side_effect=session), redirect_stdout(output):
            code = cli.check_connection(self.settings)
        self.assertEqual(code, 0)
        self.assertIn("Alerts: Write: granted", output.getvalue())
        self.assertIn("ultimate account, 100 of 100 daily submissions left", output.getvalue())
        self.http.token_status = 401
        with patch("joe_falcon.api.connection", side_effect=session), redirect_stdout(io.StringIO()) as output:
            self.assertEqual(cli.check_connection(self.settings), 1)
        self.assertIn("rejected the API client credentials", output.getvalue())

    def test_status_summary_is_logged_on_change_and_periodically(self):
        self.http.analysis_status = "running"
        with patch("joe_falcon.worker.time.time", return_value=10000), \
                self.assertLogs("joe_falcon.worker", level="INFO") as first:
            self.run_polls(4)
        summaries = [line for line in first.output if "Alerts: " in line]
        self.assertEqual(len(summaries), 1)
        self.assertIn("analysing 2", summaries[0])
        with patch("joe_falcon.worker.time.time", return_value=11000), \
                self.assertLogs("joe_falcon.worker", level="INFO") as later:
            self.run_polls(1)
        self.assertTrue(any("Alerts: " in line for line in later.output))

    def test_discovery_overlap_is_configurable(self):
        self.worker.settings = replace(self.settings, discovery_overlap_minutes=45)
        with patch("joe_falcon.worker.time.time", return_value=100000):
            self.run_polls(1)
        with patch("joe_falcon.worker.time.time", return_value=100060):
            self.run_polls(1)
        self.assertIn(f">='{timestamp(100000 - 45 * 60)}'", self.http.alert_requests[-1]["filter"])

    def test_overlap_option_default_and_validation(self):
        text = self.config_file.read_text()
        self.config_file.write_text(text.replace("discovery_overlap_minutes = 30\n", ""))
        self.assertEqual(Settings.load(self.config_file).discovery_overlap_minutes, 30)
        self.config_file.write_text(text.replace("discovery_overlap_minutes = 30", "discovery_overlap_minutes = 0"))
        with self.assertRaisesRegex(ValueError, "discovery_overlap_minutes"):
            Settings.load(self.config_file)

    def test_secrets_from_environment_and_hidden_from_repr(self):
        text = self.config_file.read_text().replace('= "example"', '= ""')
        self.config_file.write_text(text)
        env = {"FALCON_CLIENT_ID": "env-id", "FALCON_CLIENT_SECRET": "env-secret", "JOE_SANDBOX_API_KEY": "env-key"}
        with patch.dict(os.environ, env):
            settings = Settings.load(self.config_file)
        self.assertEqual((settings.client_id, settings.client_secret, settings.cloud_api_key), tuple(env.values()))
        for secret in env.values():
            self.assertNotIn(secret, repr(settings))
        with patch.dict(os.environ, {"FALCON_CLIENT_ID": ""}), self.assertRaisesRegex(ValueError, "FALCON_CLIENT_ID"):
            Settings.load(self.config_file)

    def test_template_is_valid_with_environment_credentials(self):
        env = {"FALCON_CLIENT_ID": "id", "FALCON_CLIENT_SECRET": "secret", "JOE_SANDBOX_API_KEY": "key"}
        with patch.dict(os.environ, env):
            Settings.load(ROOT / "config.example.toml")

    def test_existing_state_database_is_upgraded(self):
        path = self.path / "old.db"
        old = sqlite3.connect(path)
        old.executescript("""
            CREATE TABLE checkpoint (id INTEGER PRIMARY KEY, until INTEGER NOT NULL);
            CREATE TABLE alerts (id TEXT PRIMARY KEY, digest TEXT NOT NULL, filename TEXT NOT NULL,
                first_seen INTEGER NOT NULL, phase TEXT NOT NULL DEFAULT 'download', submission_id TEXT, message TEXT);
        """)
        old.execute("INSERT INTO alerts VALUES('alert-1',?,'test.txt',0,'poll','701',NULL)", (DIGEST,))
        old.commit()
        old.close()
        self.db.close()
        self.db = sqlite3.connect(path)
        self.addCleanup(self.db.close)
        self.worker = type(self.worker)(self.settings, self.falcon, self.sandbox, self.db)
        self.run_polls(2)
        self.assertEqual(self.db.execute("SELECT phase, attempts FROM alerts WHERE id='alert-1'").fetchone()[:], ("done", 0))


    def test_unreachable_joe_is_retried_without_manual_review(self):
        self.http.refuse_uploads = True
        with self.assertLogs("joe_falcon.worker", level="INFO") as captured:
            with patch("joe_falcon.worker.time.time", return_value=10000):
                self.run_polls(1)
            self.assertEqual(self.phases(), {"download": 2})
            self.assertEqual(list(self.worker.review()), [])
            # Within the outage delay nothing is downloaded from Falcon again.
            with patch("joe_falcon.worker.time.time", return_value=10030):
                self.run_polls(1)
            self.assertEqual(len(self.http.downloads), 1)
            self.http.refuse_uploads = False
            with patch("joe_falcon.worker.time.time", return_value=10100):
                self.run_polls(3)
        self.assertEqual(self.phases(), {"done": 2})
        self.assertEqual(len(self.http.posts), 1)
        self.assertEqual(sum("unreachable" in line for line in captured.output), 1)
        self.assertTrue(any("reachable again" in line for line in captured.output))

    def test_lost_upload_is_matched_to_its_joe_submission(self):
        self.http.submit_timeout = True
        with patch("joe_falcon.worker.time.time", return_value=10000):
            self.run_polls(1)
        self.assertEqual(self.phases(), {"sending": 1, "download": 1})
        self.http.submit_timeout = False
        self.http.uploads = [{"webid": 98, "sha256": DIGEST, "comments": "CrowdStrike Falcon SHA-256 " + DIGEST,
                              "time": datetime.fromtimestamp(10005, timezone.utc).isoformat()}]
        with patch("joe_falcon.worker.time.time", return_value=10030):
            self.run_polls(3)
        self.assertEqual(self.phases(), {"done": 2})
        self.assertEqual(len(self.http.posts), 1)
        self.assertEqual({row[0] for row in self.db.execute("SELECT submission_id FROM alerts")}, {"701"})

    def test_lost_upload_not_found_is_sent_again_after_grace(self):
        self.http.submit_timeout = True
        with patch("joe_falcon.worker.time.time", return_value=10000):
            self.run_polls(1)
        self.http.submit_timeout = False
        # An upload from another source or before this attempt does not count as ours.
        self.http.uploads = [{"webid": 5, "sha256": DIGEST, "comments": "manual upload", "time": "2026-01-01T00:00:00+00:00"}]
        with patch("joe_falcon.worker.time.time", return_value=10000 + RECONCILE_GRACE - 60):
            self.run_polls(1)
        self.assertEqual(self.phases().get("sending"), 1)
        with patch("joe_falcon.worker.time.time", return_value=10000 + RECONCILE_GRACE):
            self.run_polls(3)
        self.assertEqual(len(self.http.posts), 2)
        self.assertEqual(self.phases(), {"done": 2})

    def test_joe_rate_limit_does_not_block_falcon_comments(self):
        self.http.analysis_status = "running"
        self.run_polls(1)
        message = "Joe Sandbox Cloud Verdict: Clean\nThreat name: Not reported\nScore: 1/100\nReport: x"
        with self.db:
            self.db.execute("UPDATE alerts SET phase='comment', message=? WHERE id='alert-2'", (message,))
        self.http.throttle_path = "/api/v2/submission/info"
        delay = self.worker.tick()
        self.assertEqual(delay, 120)
        self.assertEqual(dict(self.db.execute("SELECT id, phase FROM alerts")), {"alert-1": "poll", "alert-2": "done"})

    def test_falcon_rate_limit_lets_joe_polling_continue(self):
        self.http.analysis_status = "running"
        self.run_polls(1)
        self.http.analysis_status, self.http.token_status, self.falcon.expires = "finished", 429, 0
        self.assertEqual(self.worker.tick(), 60)
        # Results are read from Joe Sandbox; comments wait until Falcon accepts requests again.
        self.assertEqual(self.phases(), {"comment": 2})

    def test_used_up_quota_pauses_uploads_only(self):
        self.http.quota_left = 0
        with self.assertLogs("joe_falcon.worker", level="INFO") as captured:
            self.run_polls(2)
            self.assertEqual((len(self.http.downloads), len(self.http.posts)), (0, 0))
            self.http.quota_left = 5
            self.run_polls(3)
        self.assertEqual(self.phases(), {"done": 2})
        self.assertEqual(sum("quota is used up" in line for line in captured.output), 1)
        self.assertTrue(any("quota available again" in line for line in captured.output))

    def test_token_expired_early_is_renewed_and_request_retried_once(self):
        self.run_polls(1)
        self.http.calls.clear()
        # The cached token still looks valid locally, as after the host wakes from suspend.
        self.http.stale_bearer = 1
        with self.falcon.request("POST", "/alerts/combined/alerts/v1", json={"limit": 1}) as response:
            self.assertEqual(response.status_code, 200)
        self.assertEqual(self.http.calls["/oauth2/token"], 1)
        self.assertEqual(self.http.calls["/alerts/combined/alerts/v1"], 2)
        # A rejection that persists with a new token is returned after one retry, not looped.
        self.http.calls.clear()
        self.http.stale_bearer = 5
        with self.falcon.request("POST", "/alerts/combined/alerts/v1", json={"limit": 1}) as response:
            self.assertEqual(response.status_code, 401)
        self.assertEqual(self.http.calls["/alerts/combined/alerts/v1"], 2)

    def test_comment_not_found_is_posted_again_after_grace(self):
        with patch("joe_falcon.worker.time.time", return_value=10000):
            self.run_polls(2)
            self.http.drop_comments = True
            self.run_polls(1)
        self.assertEqual(self.phases(), {"posting": 2})
        self.http.drop_comments = False
        with patch("joe_falcon.worker.time.time", return_value=10000 + COMMENT_GRACE - 30):
            self.run_polls(1)
        self.assertEqual(self.phases(), {"posting": 2})
        with patch("joe_falcon.worker.time.time", return_value=10000 + COMMENT_GRACE):
            self.run_polls(2)
        self.assertEqual(self.phases(), {"done": 2})
        self.assertEqual(sorted(note["composite_ids"][0] for note in self.http.notes), ["alert-1", "alert-2"])

    def test_comment_in_doubt_without_timestamp_needs_review(self):
        # Rows written by an older release carry no send time, so they keep the manual procedure.
        self.run_polls(2)
        with self.db:
            self.db.execute("UPDATE alerts SET phase='posting', sent_at=NULL")
        self.run_polls(1)
        self.assertEqual([row["id"] for row in self.worker.review()], ["alert-1", "alert-2"])
        self.worker.resolve("alert-1", "retry")
        self.worker.resolve("alert-2", "posted")
        self.run_polls(1)
        self.assertEqual(self.phases(), {"done": 2})
        self.assertEqual(len(self.http.notes), 1)

    def test_unexpected_error_is_logged_once_and_other_alerts_continue(self):
        self.http.analysis_status = "running"
        self.run_polls(1)
        message = "Joe Sandbox Cloud Verdict: Clean\nThreat name: Not reported\nScore: 1/100\nReport: x"
        with self.db:
            self.db.execute("UPDATE alerts SET phase='comment', message=? WHERE id='alert-2'", (message,))
        with patch.object(self.sandbox, "result", side_effect=TypeError("unexpected payload")), \
                self.assertLogs("joe_falcon.worker", level="ERROR") as captured:
            self.run_polls(3)
        self.assertEqual(len(captured.output), 1)
        self.assertIn("Traceback", captured.output[0])
        self.assertEqual(dict(self.db.execute("SELECT id, phase FROM alerts")), {"alert-1": "poll", "alert-2": "done"})


def load_tests(loader, tests, pattern):
    # Run only the cases defined here; the inherited WorkflowTest cases already run from test_workflow.
    names = [name for name in vars(ImprovementTest) if name.startswith("test_")]
    return unittest.TestSuite(ImprovementTest(name) for name in sorted(names))


if __name__ == "__main__":
    unittest.main()
