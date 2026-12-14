"""Persist alert progress and resume safe operations after an interruption."""
from datetime import datetime, timezone
import logging
import re
import sqlite3
import time

import requests

from .api import (AuthFailed, InvalidSample, MissingFile, NoAnalysisResult, Rejected, ServiceError, Throttled, WrongRegion,
                  not_sent)

log = logging.getLogger(__name__)
API_ERRORS = (ServiceError, requests.RequestException, KeyError, ValueError)
# A file Joe Sandbox keeps refusing is retried with growing delays, then skipped.
MAX_SUBMIT_ATTEMPTS = 5
MAX_RETRY_DELAY = 3600
SUMMARY_INTERVAL = 600
# advance() builds its UPDATE from these names only; values are always bound parameters.
ALERT_COLUMNS = {"phase", "submission_id", "message", "attempts", "next_try", "sent_at"}
# An upload whose reply was lost is searched for in Joe Sandbox; if it has not appeared by then, it is sent again.
RECONCILE_GRACE = 600
# A Falcon comment whose reply was lost is looked for on the alert; if it has not appeared by then, it is posted again.
COMMENT_GRACE = 300
# While Joe Sandbox cannot be reached, uploads and polling pause with growing delays up to this limit.
MAX_OUTAGE_DELAY = 900


def timestamp(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Worker:
    def __init__(self, settings, falcon, sandbox, database):
        self.settings, self.falcon, self.sandbox = settings, falcon, sandbox
        self.db = database
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS checkpoint (id INTEGER PRIMARY KEY, until INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY, digest TEXT NOT NULL, filename TEXT NOT NULL,
                first_seen INTEGER NOT NULL, phase TEXT NOT NULL DEFAULT 'download',
                submission_id TEXT, message TEXT
            );
            CREATE INDEX IF NOT EXISTS by_digest ON alerts(digest);
            CREATE INDEX IF NOT EXISTS by_phase ON alerts(phase);
        """)
        # Add columns introduced after the first release to an existing state volume.
        columns = {row["name"] for row in self.db.execute("PRAGMA table_info(alerts)")}
        with self.db:
            for name, definition in (("attempts", "INTEGER NOT NULL DEFAULT 0"), ("next_try", "INTEGER NOT NULL DEFAULT 0"),
                                     ("quarantined", "INTEGER"), ("sent_at", "INTEGER")):
                if name not in columns:
                    self.db.execute(f"ALTER TABLE alerts ADD COLUMN {name} {definition}")
        self.discovery_error = None
        self.last_summary = (None, 0)
        self.unavailable, self.results = set(), {}
        self.joe_failures, self.joe_wait_until, self.quota_paused = 0, 0, False
        self.paused, self.retry_after, self.quota_left, self.reconcile_warned = set(), 0, None, set()
        self.crash_logged = set()

    def discover(self, now):
        cursor = self.db.execute("SELECT until FROM checkpoint WHERE id=1").fetchone()
        # Replay an overlap to pick up alerts indexed after the previous scan; alert IDs prevent duplicates.
        overlap = self.settings.discovery_overlap_minutes * 60
        start = cursor["until"] - overlap if cursor else now - self.settings.initial_lookback_hours * 3600
        for alert in self.falcon.alerts(timestamp(start), timestamp(now)):
            digest = str(alert.get("sha256", "")).lower()
            alert_id = alert.get("composite_id")
            if not alert_id or not re.fullmatch(r"[0-9a-f]{64}", digest):
                continue
            # On-write detections name the writing process (for example 7zG.exe); the detected file is the entry
            # in quarantined_files or associated_files whose hash matches the alert.
            path = next((entry.get("filepath") or entry.get("filename")
                         for entry in (alert.get("quarantined_files") or []) + (alert.get("associated_files") or [])
                         if isinstance(entry, dict) and str(entry.get("sha256", "")).lower() == digest
                         and (entry.get("filepath") or entry.get("filename"))), None)
            basename = re.split(r"[/\\]", str(path or alert.get("filename") or alert.get("filepath") or ""))[-1]
            filename = re.sub(r"[^a-zA-Z0-9_.-]", "_", basename)[-200:].strip(".") or digest
            # Falcon only offers a file for download after quarantining it; keep the alert's disposition for the skip reason.
            details = alert.get("pattern_disposition_details")
            quarantined = int(bool(details.get("quarantine_file"))) if isinstance(details, dict) else None
            with self.db:
                inserted = self.db.execute(
                    "INSERT OR IGNORE INTO alerts(id,digest,filename,first_seen,quarantined) VALUES(?,?,?,?,?)",
                    (alert_id, digest, filename, now, quarantined)).rowcount
            if inserted:
                log.info("Queued Falcon alert %s SHA-256 %s", alert_id, digest)
        with self.db:
            # Advance only after every page is queued. Replaying a partial scan is safe by alert ID.
            self.db.execute("INSERT OR REPLACE INTO checkpoint VALUES(1,?)", (now,))

    def advance(self, row, phase, **changes):
        # Commit the next phase and its submission ID or message in one transaction.
        columns = {"phase": phase, **changes}
        unknown = set(columns) - ALERT_COLUMNS
        if unknown:
            raise ValueError(f"Unknown alert columns: {sorted(unknown)}")
        assignments = ", ".join(key + "=?" for key in columns)
        # Safe: column names are checked against ALERT_COLUMNS above, and every value is a bound parameter.
        query = f"UPDATE alerts SET {assignments} WHERE id=?"  # nosec B608
        with self.db:
            self.db.execute(query, (*columns.values(), row["id"]))

    def prepare(self, row, now):
        # Reuse a live or completed submission for the same bytes; a failed one would never produce a verdict.
        existing = self.db.execute(
            "SELECT submission_id FROM alerts WHERE digest=? AND submission_id IS NOT NULL "
            "AND phase IN ('poll','comment','posting','done') LIMIT 1", (row["digest"],)).fetchone()
        if existing:
            self.advance(row, "poll", submission_id=existing["submission_id"])
            return
        # Another alert may have sent these bytes and lost the reply. Wait for reconciliation.
        if self.db.execute("SELECT 1 FROM alerts WHERE digest=? AND phase='sending'",
                           (row["digest"],)).fetchone():
            return
        # Joe Sandbox refused these bytes recently; wait out the delay shared by every alert for the file.
        if self.db.execute("SELECT 1 FROM alerts WHERE digest=? AND phase='download' AND next_try>?",
                           (row["digest"], now)).fetchone():
            return
        # Download from Falcon only when the file can be sent on straight away.
        if not self.can_upload(now):
            return
        try:
            # Ask Falcon for each file once per cycle, however many alerts reference it.
            if row["digest"] in self.unavailable:
                raise MissingFile
            payload = self.falcon.sample(row["digest"])
        except MissingFile:
            self.unavailable.add(row["digest"])
            if now - row["first_seen"] >= self.settings.sample_wait_minutes * 60:
                self.skip(row, "Falcon did not quarantine this file, so it cannot be downloaded for analysis."
                          if row["quarantined"] == 0 else "Falcon could not supply the file for analysis.")
            return
        except InvalidSample as exc:
            self.skip(row, str(exc))
            return
        except API_ERRORS:
            self.unavailable.add(row["digest"])
            raise

        # A lost POST response can mean the upload succeeded. Persist intent before sending.
        self.advance(row, "sending", sent_at=now)
        try:
            submission = self.sandbox.submit(payload, row["filename"], row["digest"])
        except Throttled as exc:
            self.advance(row, "download", sent_at=None)
            self.throttled(exc)
            return
        except Rejected as exc:
            self.refused(row, now, exc)
            return
        except API_ERRORS as exc:
            if not_sent(exc):
                self.advance(row, "download", sent_at=None)
                self.joe_unreachable(now, exc)
                return
            # The upload may have arrived: reconcile() looks for it on later cycles.
            self.paused.add("joe")
            raise
        self.joe_reachable()
        if self.quota_left and self.quota_left > 0:
            self.quota_left -= 1
        self.advance(row, "poll", submission_id=submission, sent_at=None)
        log.info("Falcon alert %s submitted to Joe Sandbox as %s", row["id"], submission)

    def can_upload(self, now):
        # Uploads need both services free of rate limits, Joe Sandbox reachable, and submission quota left.
        if self.paused or now < self.joe_wait_until:
            return False
        if self.quota_left is None:
            try:
                quota = self.sandbox.account().get("quota") or {}
                left = [period["remaining"] for period in quota.values()
                        if isinstance(period, dict) and type(period.get("remaining")) is int]
                self.quota_left = min(left) if left else -1
                self.joe_reachable()
            except Throttled as exc:
                self.throttled(exc)
                return False
            except API_ERRORS as exc:
                if not_sent(exc):
                    self.joe_unreachable(now, exc)
                    return False
                self.quota_left = -1  # Unknown quota must not block uploads.
        if self.quota_left == 0:
            if not self.quota_paused:
                log.warning("Joe Sandbox submission quota is used up; uploads paused until it resets, "
                            "polling and comments continue")
                self.quota_paused = True
            return False
        if self.quota_paused:
            log.info("Joe Sandbox submission quota available again; uploads resumed")
            self.quota_paused = False
        return True

    def joe_available(self, now):
        return "joe" not in self.paused and now >= self.joe_wait_until

    def joe_unreachable(self, now, exc):
        # Nothing reached Joe Sandbox, so retrying is safe; wait longer after each failed attempt.
        self.joe_failures += 1
        delay = min(self.settings.poll_seconds * 2 ** (self.joe_failures - 1), MAX_OUTAGE_DELAY)
        self.joe_wait_until = now + delay
        self.paused.add("joe")
        if self.joe_failures == 1:
            log.warning("Joe Sandbox unreachable (%s); nothing was sent. Uploads and polling paused, retrying with "
                        "growing delays up to %d minutes", safe_error(exc), MAX_OUTAGE_DELAY // 60)

    def joe_reachable(self):
        if self.joe_failures:
            log.info("Joe Sandbox reachable again after %d failed attempts", self.joe_failures)
        self.joe_failures, self.joe_wait_until = 0, 0

    def throttled(self, exc):
        # A rate limit pauses only the service that sent it; the main loop waits out Retry-After before the next cycle.
        service = "falcon" if exc.url.startswith(self.settings.base_url) else "joe"
        if service not in self.paused:
            log.warning("%s rate limit reached; its requests pause until the next cycle (retry after %ds)",
                        "Falcon" if service == "falcon" else "Joe Sandbox", exc.seconds)
        self.paused.add(service)
        self.retry_after = max(self.retry_after, exc.seconds)

    def reconcile(self, now):
        # Settle writes whose reply was lost by checking the remote service, instead of waiting for an operator.
        self.reconcile_uploads(now)
        self.reconcile_comments(now)

    def reconcile_comments(self, now):
        for row in self.db.execute("SELECT * FROM alerts WHERE phase='posting' AND sent_at IS NOT NULL").fetchall():
            if "falcon" in self.paused:
                return
            try:
                arrived = row["message"] in self.falcon.alert_comments(row["id"])
            except Throttled as exc:
                self.throttled(exc)
                return
            except API_ERRORS as exc:
                if row["id"] not in self.reconcile_warned:
                    log.warning("Could not check comments on Falcon alert %s (%s); will retry, or inspect with the "
                                "review command", row["id"], safe_error(exc))
                    self.reconcile_warned.add(row["id"])
                continue
            if arrived:
                self.advance(row, "done", sent_at=None)
                log.info("Comment on Falcon alert %s confirmed after its reply was lost", row["id"])
            elif now - row["sent_at"] >= COMMENT_GRACE:
                self.advance(row, "comment", sent_at=None)
                log.warning("Comment not found on Falcon alert %s after %d minutes; posting it again",
                            row["id"], COMMENT_GRACE // 60)

    def reconcile_uploads(self, now):
        for row in self.db.execute("SELECT * FROM alerts WHERE phase='sending' AND sent_at IS NOT NULL").fetchall():
            if not self.joe_available(now):
                return
            try:
                submission = self.sandbox.find_submission(row["digest"], row["sent_at"])
            except Throttled as exc:
                self.throttled(exc)
                return
            except API_ERRORS as exc:
                if not_sent(exc):
                    self.joe_unreachable(now, exc)
                    return
                if row["id"] not in self.reconcile_warned:
                    log.warning("Could not reconcile Falcon alert %s (%s); inspect with the review command",
                                row["id"], safe_error(exc))
                    self.reconcile_warned.add(row["id"])
                continue
            self.joe_reachable()
            if submission:
                self.advance(row, "poll", submission_id=submission, sent_at=None)
                log.info("Falcon alert %s: lost upload reply matched to Joe Sandbox submission %s", row["id"], submission)
            elif now - row["sent_at"] >= RECONCILE_GRACE:
                self.advance(row, "download", sent_at=None, next_try=0)
                log.warning("Falcon alert %s: upload not found in Joe Sandbox after %d minutes; sending it again",
                            row["id"], RECONCILE_GRACE // 60)

    def refused(self, row, now, exc):
        # Joe Sandbox definitely refused the upload: back off for every alert of this file, then give up.
        attempts = row["attempts"] + 1
        if attempts >= MAX_SUBMIT_ATTEMPTS:
            reason = f"Joe Sandbox rejected the file {attempts} times ({exc})."
            log.error("Joe Sandbox rejected SHA-256 %s %d times (%s); giving up on its alerts", row["digest"], attempts, exc)
            for other in self.db.execute("SELECT * FROM alerts WHERE digest=? AND (phase='download' OR id=?)",
                                         (row["digest"], row["id"])).fetchall():
                self.skip(other, reason)
            return
        delay = min(self.settings.poll_seconds * 2 ** attempts, MAX_RETRY_DELAY)
        with self.db:
            # Other alerts left in sending by a lost reply stay there for review.
            self.db.execute("UPDATE alerts SET phase='download', attempts=?, next_try=? "
                            "WHERE digest=? AND (phase='download' OR id=?)",
                            (attempts, now + delay, row["digest"], row["id"]))
        log.warning("Joe Sandbox rejected SHA-256 %s (%s); attempt %d of %d, next try in %ds",
                    row["digest"], exc, attempts, MAX_SUBMIT_ATTEMPTS, delay)

    def skip(self, row, reason):
        self.advance(row, "skipped", message=reason)
        log.warning("Falcon alert %s SHA-256 %s skipped: %s", row["id"], row["digest"], reason)

    def process(self, row, now):
        if row["phase"] == "download":
            self.prepare(row, now)
        elif row["phase"] == "poll":
            # Alerts sharing a submission read its result once per cycle.
            submission = row["submission_id"]
            if submission not in self.results:
                if not self.joe_available(now):
                    return
                try:
                    self.results[submission] = self.sandbox.result(submission)
                    self.joe_reachable()
                except NoAnalysisResult as exc:
                    self.results[submission] = exc
                except API_ERRORS as exc:
                    if not_sent(exc):
                        self.joe_unreachable(now, exc)
                        return
                    raise
            message = self.results[submission]
            if isinstance(message, NoAnalysisResult):
                self.skip(row, str(message))
                return
            if message is not None:
                self.advance(row, "comment", message=message)
        elif row["phase"] == "comment":
            if not self.settings.post_alert_comments:
                self.advance(row, "done")
                log.info("Falcon alert %s completed with alert comments disabled", row["id"])
                return
            # Re-evaluate comments queued by an older installation before sending them.
            if not row["message"].startswith("Joe Sandbox Cloud Verdict: "):
                if row["submission_id"]:
                    self.advance(row, "poll", message=None)
                else:
                    self.skip(row, row["message"])
                return
            if "falcon" in self.paused:
                return
            # Record intent before writing to Falcon so a lost reply cannot duplicate the comment.
            self.advance(row, "posting", sent_at=now)
            try:
                self.falcon.comment(row["id"], row["message"])
            except Rejected:
                self.advance(row, "comment", sent_at=None)
                raise
            except API_ERRORS as exc:
                if not_sent(exc):
                    self.advance(row, "comment", sent_at=None)
                # Otherwise the comment may have arrived: reconcile() checks the alert on later cycles.
                raise
            self.advance(row, "done", sent_at=None)
            log.info("Comment delivered to Falcon alert %s", row["id"])

    def tick(self):
        """Run one cycle and return the minimum seconds to wait before the next, for rate limits."""
        now = int(time.time())
        self.unavailable, self.results = set(), {}
        self.paused, self.retry_after, self.quota_left = set(), 0, None
        try:
            self.discover(now)
        except Throttled as exc:
            self.throttled(exc)
        except API_ERRORS as exc:
            self.discovery_failed(exc)
        except Exception as exc:  # noqa: BLE001
            self.unexpected("Falcon discovery", exc)
        else:
            if self.discovery_error:
                log.info("Falcon discovery recovered")
            self.discovery_error = None
        try:
            self.reconcile(now)
        except Exception as exc:  # noqa: BLE001
            self.unexpected("reconciling interrupted writes", exc)
        pending = self.db.execute("SELECT id FROM alerts WHERE phase IN ('download','poll','comment') ORDER BY rowid")
        for (alert_id,) in pending.fetchall():
            # Re-read the row: handling an earlier alert for the same file may already have moved it on.
            row = self.db.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
            if row["phase"] not in ("download", "poll", "comment"):
                continue
            try:
                self.process(row, now)
            except Throttled as exc:
                self.throttled(exc)
            except API_ERRORS as exc:
                phase = self.db.execute("SELECT phase FROM alerts WHERE id=?", (row["id"],)).fetchone()[0]
                action = {"sending": "will look for it in Joe Sandbox", "posting": "will check the alert's comments"}.get(
                    phase, "will retry")
                log.warning("Falcon alert %s at %s (%s); %s", row["id"], phase, safe_error(exc), action)
            except Exception as exc:  # noqa: BLE001 - one alert's unexpected failure must not stop the others
                self.unexpected(f"processing Falcon alert {row['id']}", exc)
        self.summarize(now)
        return self.retry_after

    def unexpected(self, context, exc):
        # Log a traceback once per kind of failure; repeats would only flood the log.
        key = (context, type(exc).__name__, str(exc)[:200])
        if key not in self.crash_logged:
            log.error("Unexpected error while %s; continuing", context, exc_info=exc)
            self.crash_logged.add(key)

    def discovery_failed(self, exc):
        # Report a failure once, not on every poll; configuration errors need an operator.
        message = safe_error(exc)
        if message != self.discovery_error:
            if isinstance(exc, (AuthFailed, WrongRegion)):
                log.error("Falcon discovery failed: %s; fix config.toml or run check-connection", message)
            else:
                log.warning("Falcon discovery failed (%s); will retry", message)
        self.discovery_error = message

    def summarize(self, now):
        # Show progress when it changes, and at least every ten minutes so an idle service is visibly alive.
        counts = dict(self.db.execute("SELECT phase, count(*) FROM alerts GROUP BY phase").fetchall())
        counts["review"] = counts.get("sending", 0) + counts.get("posting", 0)
        summary = ", ".join(f"{label} {counts.get(phase, 0)}" for label, phase in (
            ("waiting for file", "download"), ("analysing", "poll"), ("commenting", "comment"), ("done", "done"),
            ("skipped", "skipped"), ("awaiting review", "review")))
        if summary != self.last_summary[0] or now - self.last_summary[1] >= SUMMARY_INTERVAL:
            log.info("Alerts: %s", summary)
            self.last_summary = (summary, now)

    def review(self):
        return self.db.execute("SELECT id,digest,phase FROM alerts WHERE phase IN ('sending','posting') ORDER BY id")

    def resolve(self, alert_id, decision):
        row = self.db.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        # An operator can attach a verified submission ID, or authorize a retry after checking.
        if row and row["phase"] == "sending":
            if re.fullmatch(r"[0-9]+", decision):
                self.advance(row, "poll", submission_id=decision)
                return
            if decision == "retry":
                self.advance(row, "download", next_try=0)
                return
        if row and row["phase"] == "posting" and decision in {"posted", "retry"}:
            self.advance(row, "done" if decision == "posted" else "comment")
            return
        raise ValueError("Decision does not match an alert awaiting review")


def safe_error(exc):
    # Request exception messages may contain query strings or proxy credentials.
    return str(exc) if isinstance(exc, ServiceError) else type(exc).__name__
