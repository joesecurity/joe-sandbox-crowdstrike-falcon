"""HTTP clients for the Falcon alert workflow and Joe Sandbox Cloud."""
from datetime import datetime
import hashlib
import logging
import re
import time
from urllib.parse import quote

import requests
from urllib3.exceptions import NewConnectionError


# Falcon answers a token request sent to the wrong cloud with a redirect and its region in X-Cs-Region.
REGION_URLS = {"us-1": "https://api.crowdstrike.com", "us-2": "https://api.us-2.crowdstrike.com",
               "eu-1": "https://api.eu-1.crowdstrike.com", "us-gov-1": "https://api.laggar.gcw.crowdstrike.com"}


class ServiceError(Exception):
    pass


class Rejected(ServiceError):
    """The remote service explicitly rejected the request."""


class ReverserUnavailable(Rejected):
    """The account lacks Joe Reverser and the submission was rejected."""


class AuthFailed(Rejected):
    """Falcon refused the API client credentials."""


class WrongRegion(ServiceError):
    def __init__(self, region):
        self.region = region
        hint = f"; Falcon reports region {region}, use {REGION_URLS[region]}" if region in REGION_URLS else ""
        super().__init__(f"base_url does not match this tenant's Falcon region{hint}")


class Throttled(Rejected):
    def __init__(self, seconds, url=""):
        # The URL tells the worker which service to pause; other work continues.
        self.seconds, self.url = seconds, url
        super().__init__(f"Rate limited; retry after {seconds}s")


class MissingFile(Exception):
    pass


class InvalidSample(Exception):
    pass


class NoAnalysisResult(Exception):
    """The submission ended without a completed analysis result."""


def check_http(response):
    code = response.status_code
    if code == 429:
        delay = response.headers.get("Retry-After", "")
        raise Throttled(int(delay) if delay.isdigit() else 60, response.request.url if response.request else "")
    # A timeout can leave a remote write in doubt. Only a definite rejection permits a retry.
    if 400 <= code < 500 and code != 408:
        raise Rejected(f"HTTP {code} from {response.request.method} {response.request.path_url.split('?')[0]}")
    if not 200 <= code < 300:
        raise ServiceError(f"Unexpected HTTP {code}")


def not_sent(exc):
    # True when the request failed before the connection opened, so the remote service cannot have received it.
    if isinstance(exc, (requests.ConnectTimeout, requests.exceptions.SSLError)):
        return True
    if isinstance(exc, requests.ConnectionError):
        reason = getattr(exc.args[0], "reason", None) if exc.args else None
        return isinstance(reason, NewConnectionError) or isinstance(getattr(reason, "original_error", None),
                                                                    NewConnectionError)
    return False


def json_body(response):
    check_http(response)
    data = response.json()
    if not isinstance(data, dict):
        raise ServiceError("Expected a JSON object")
    if data.get("errors") or data.get("error"):
        raise ServiceError("Service reported an error in the response")
    return data


def connection(settings):
    session = requests.Session()
    # Use the customer's configured proxy for both services, including sample transfers.
    session.trust_env = False
    if settings.proxy_url:
        session.proxies["https"] = settings.proxy_url
    return session


class Falcon:
    def __init__(self, settings):
        self.settings = settings
        self.http = connection(settings)
        # Empty placeholder until the first sign-in, not a credential.
        self.token = ""  # nosec B105
        self.expires = 0
        self.region = ""

    def renew_token(self):
        # Renew before expiry. Returns True when a new token was fetched.
        if time.monotonic() < self.expires:
            return False
        with self.http.post(self.settings.base_url + "/oauth2/token",
                            data={"client_id": self.settings.client_id,
                                  "client_secret": self.settings.client_secret},
                            timeout=self.settings.timeout_seconds, allow_redirects=False) as response:
            if 300 <= response.status_code < 400:
                raise WrongRegion(response.headers.get("X-Cs-Region", "").lower())
            if response.status_code in (401, 403):
                raise AuthFailed(f"Falcon rejected the API client credentials (HTTP {response.status_code}); "
                                 "check client_id and client_secret")
            self.region = response.headers.get("X-Cs-Region", "").lower()
            token = json_body(response)
            self.token = token["access_token"]
            self.expires = time.monotonic() + max(1, int(token["expires_in"]) - 60)
        return True

    def request(self, method, path, **kwargs):
        for attempt in (1, 2):
            fresh = self.renew_token()
            response = self.http.request(method, self.settings.base_url + path,
                                         headers={"Authorization": "Bearer " + self.token},
                                         timeout=self.settings.timeout_seconds, allow_redirects=False, **kwargs)
            if response.status_code != 401:
                return response
            self.expires = 0
            if fresh or attempt == 2:
                return response
            # Falcon expired the token early, for example while the host slept (the monotonic clock stops during
            # suspend). A 401 means the request was not processed, so retry once with a new token.
            response.close()
        return response

    def alerts(self, start, end):
        filters = f"product:'epp'+created_timestamp:>='{start}'+created_timestamp:<='{end}'"
        body = {"filter": filters, "sort": "created_timestamp|asc", "limit": 100}
        # Track page tokens so a repeated cursor cannot trap a discovery run in a loop.
        seen = set()
        while True:
            with self.request("POST", "/alerts/combined/alerts/v1", json=body) as response:
                page = json_body(response)
            yield from page["resources"]
            cursor = page["meta"].get("pagination", {}).get("after")
            if not cursor:
                return
            if cursor in seen:
                raise ServiceError("Falcon returned a repeated pagination cursor")
            seen.add(cursor)
            body["after"] = cursor

    def sample(self, digest):
        limit = self.settings.max_file_mb * 1024 * 1024
        with self.request("GET", "/samples/entities/samples/v3", stream=True,
                          params={"ids": digest, "password_protected": "false"}) as response:
            if response.status_code == 404:
                raise MissingFile
            check_http(response)
            content = bytearray()
            for chunk in response.iter_content(65536):
                if len(content) + len(chunk) > limit:
                    raise InvalidSample("File exceeds the configured size limit.")
                content.extend(chunk)
        # Verify the actual bytes against the alert hash before sending them to Joe Sandbox.
        if not content or hashlib.sha256(content).hexdigest() != digest:
            raise InvalidSample("Downloaded file does not match the Falcon SHA-256.")
        return bytes(content)

    def check_scopes(self):
        # Each probe reads or writes nothing: a refusal shows a missing scope, any other answer shows access.
        alerts = self.request("POST", "/alerts/combined/alerts/v1", json={"limit": 1})
        samples = self.request("GET", "/samples/entities/samples/v3", params={"ids": "0" * 64})
        comments = self.request("PATCH", "/alerts/entities/alerts/v3", json={"composite_ids": []})
        result = {}
        for name, response in (("Alerts: Read", alerts), ("Sample uploads: Read", samples), ("Alerts: Write", comments)):
            with response:
                result[name] = response.status_code not in (401, 403)
        return result

    def alert_comments(self, alert_id):
        # Read back the comments on one alert, to check whether a comment whose reply was lost arrived.
        with self.request("POST", "/alerts/entities/alerts/v2", json={"composite_ids": [alert_id]}) as response:
            resources = json_body(response).get("resources") or []
        return [entry.get("value") for alert in resources if isinstance(alert, dict)
                for entry in alert.get("comments") or [] if isinstance(entry, dict)]

    def comment(self, alert_id, message):
        # Falcon addresses an alert by composite ID. Append the result to its existing comments.
        body = {"composite_ids": [alert_id],
                "action_parameters": [{"name": "append_comment", "value": message}]}
        with self.request("PATCH", "/alerts/entities/alerts/v3", json=body) as response:
            check_http(response)
            if response.content:
                json_body(response)


class Sandbox:
    def __init__(self, settings):
        self.settings = settings
        self.http = connection(settings)
        self.request_reverser = settings.enable_reverser

    def call(self, endpoint, fields, files=None):
        with self.http.post(self.settings.cloud_api_url + "/v2/" + endpoint,
                            data={"apikey": self.settings.cloud_api_key, **fields}, files=files,
                            timeout=self.settings.timeout_seconds, allow_redirects=False) as response:
            # Fall back only on the explicit entitlement rejection of a Reverser submission.
            if 400 <= response.status_code < 500 and response.status_code not in (408, 429):
                try:
                    payload = response.json()
                except ValueError:
                    payload = None
                errors = payload.get("errors") if isinstance(payload, dict) else None
                if (response.status_code == 400 and fields.get("analyze-on-reverser") == "1"
                        and isinstance(errors, list) and len(errors) == 1 and isinstance(errors[0], dict)
                        and not payload.get("data") and errors[0].get("code") == 1
                        and errors[0].get("message") == "Joe Reverser is not enabled for your account"):
                    raise ReverserUnavailable("Joe Reverser is not enabled for this account")
                # Keep Joe Sandbox's own reason so a skipped alert explains why the file was refused.
                reason = errors[0].get("message") if isinstance(errors, list) and errors and isinstance(errors[0], dict) else ""
                raise Rejected(f"HTTP {response.status_code} from Joe Sandbox {endpoint}" + (f": {reason}" if reason else ""))
            return json_body(response)["data"]

    def account(self):
        return self.call("account/info", {})

    def find_submission(self, digest, since):
        """Find the connector's own upload of these bytes made after `since`, for an upload whose reply was lost.

        Returns the submission ID, or None when Joe Sandbox has no such upload. Raises ServiceError when an upload
        exists but its submission cannot be identified, so the alert stays for manual review.
        """
        comment = "CrowdStrike Falcon SHA-256 " + digest

        def recent(item):
            # Allow for clock differences between this host and Joe Sandbox.
            return datetime.fromisoformat(item["time"]).timestamp() >= since - 300

        def ours(item):
            return (str(item.get("sha256", "")).lower() == digest and item.get("comments") == comment
                    and item.get("time") and recent(item))

        webids = {str(item["webid"]) for item in self.call("analysis/search", {"q": digest}) or [] if ours(item)}
        if not webids:
            return None
        for entry in (self.call("submission/list", {}) or [])[:50]:
            info = self.call("submission/info", {"submission_id": entry["submission_id"]})
            if any(str(item.get("webid")) in webids for item in info.get("analyses") or []):
                return str(entry["submission_id"])
            if info.get("time") and not recent(info):
                break
        raise ServiceError("upload found in Joe Sandbox, but not its submission ID")

    def submit(self, content, filename, digest):
        # The tag lets Joe Sandbox users filter submissions that came from this connector.
        fields = {"comments": "CrowdStrike Falcon SHA-256 " + digest, "tags[]": "CrowdStrike Falcon",
                  "report-cache": "1", "accept-tac": "1",
                  "analyze-on-reverser": "1" if self.request_reverser else "0"}
        files = {"sample": (filename, content, "application/octet-stream")}
        try:
            data = self.call("submission/new", fields, files)
        except ReverserUnavailable:
            logging.getLogger(__name__).warning("Joe Reverser is unavailable; continuing with Joe Sandbox Cloud")
            self.request_reverser = False
            fields["analyze-on-reverser"] = "0"
            data = self.call("submission/new", fields, files)
        submission_id = str(data.get("submission_id", ""))
        if not re.fullmatch(r"[0-9]+", submission_id):
            raise ServiceError("Submission response did not contain a valid ID")
        return submission_id

    def result(self, submission_id):
        # Include previously requested Reverser jobs even if the setting has since changed.
        data = self.call("submission/info", {"submission_id": submission_id, "include-reverser-analyses": "1"})
        link = self.settings.report_base_url + "/submission/" + quote(submission_id, safe="")
        failed = {"failed", "error", "cancelled", "canceled"}
        status = str(data.get("status", "")).lower()
        if status in failed:
            raise NoAnalysisResult(f"Joe Sandbox submission {submission_id} {status}")
        if status != "finished":
            return None
        verdicts = []
        scores = []
        names = {}
        analyses = data.get("analyses") or []
        if not analyses or any(not item.get("webid") for item in analyses):
            raise NoAnalysisResult(f"Joe Sandbox submission {submission_id} is missing analysis IDs")
        # Falcon gets one comment after every analysis in this submission has finished.
        for item in analyses:
            report = self.call("analysis/info", {"webid": item["webid"]})
            if str(report.get("webid")) != str(item["webid"]):
                raise ServiceError("Analysis ID mismatch")
            status = str(report.get("status", "")).lower()
            if status in failed:
                raise NoAnalysisResult(f"Joe Sandbox analysis {item['webid']} {status}")
            if status != "finished":
                return None
            runs = report.get("runs") or []
            name = report.get("threatname")
            if isinstance(name, str):
                name = " ".join(name.split())
                if name and name.casefold() not in {"unknown", "none", "n/a", "-"}:
                    names.setdefault(name.casefold(), name)
            for part in [report, *runs]:
                if "detection" in part or part is not report or not runs:
                    verdicts.append(str(part.get("detection", "unknown")).lower())
                if part.get("error"):
                    verdicts.append("unknown")
                score = part.get("score")
                if type(score) in (float, int) and 0 <= score <= 100:
                    scores.append(score)
        # A single malicious or suspicious detection takes precedence. Clean requires agreement.
        if "malicious" in verdicts:
            verdict = "Malicious"
        elif "suspicious" in verdicts:
            verdict = "Suspicious"
        elif verdicts and all(value == "clean" for value in verdicts):
            verdict = "Clean"
        else:
            verdict = "Unknown"
        threat_name = ", ".join(names.values()) or "Not reported"
        score_text = f"{max(scores):g}/100" if scores else "Not reported"
        return f"Joe Sandbox Cloud Verdict: {verdict}\nThreat name: {threat_name}\nScore: {score_text}\nReport: {link}"
