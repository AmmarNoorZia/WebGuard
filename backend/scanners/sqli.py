"""One harmless SQL-Injection authentication-bypass test for the team's two
loopback labs.

Only POST /login is used, exactly twice: a control request with made-up
credentials that must fail, and one request using a classic boolean-based
auth-bypass username. Detection never relies on guessing a real password -
if the bypass works, the comment-based payload makes the password clause
irrelevant, exactly like the deliberately vulnerable login() in dummy Site A.
Unlike the other scanners, the login response's redirect is observed (never
followed) rather than blocked, since a 302 to /dashboard is the signal.
"""
from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests

from .xss_reflected import LocalHTTP, ScanBlocked, ScanIncomplete, validate_target

MODULE = "sqli"
LOGIN_PATH = "/login"
INJECTION_USERNAME = "' OR '1'='1' -- "
LIMITATION = ("This controlled /login test covers one classic boolean-based auth-bypass payload only. Not "
              "detected does not prove the website is free of SQL Injection; other parameters, payload styles "
              "and endpoints are not tested.")
REMEDIATION = ("Never build SQL by string concatenation. Use parameterised queries / prepared statements for "
               "every value that comes from the request, verify passwords with a constant-time hash check in "
               "application code (not inside the SQL WHERE clause), and apply least-privilege database "
               "accounts as defense in depth.")


class SQLiHTTP(LocalHTTP):
    MAX_REQUESTS = 4
    ALLOWED_REQUESTS = {"POST": {LOGIN_PATH}}

    def request(self, method, url, data=None):
        """Like LocalHTTP.request, but a 3xx is the signal we are testing for,
        so it is captured instead of being treated as a blocked redirect."""
        parts = urlsplit(url)
        base = urlsplit(self.origin)
        if ((parts.scheme, parts.netloc) != (base.scheme, base.netloc)
                or parts.path not in self.ALLOWED_REQUESTS.get(method, set()) or parts.fragment or parts.query):
            raise ScanBlocked("Blocked request outside the permitted local login endpoint.")
        self.count += 1
        remaining = self.deadline - time.monotonic()
        if self.count > self.MAX_REQUESTS or remaining <= 0:
            raise ScanIncomplete("Local request or time limit reached.")
        with self.session.post(url, data=data, allow_redirects=False, timeout=min(4, remaining), stream=True,
                                headers={"User-Agent": "WebGuard-Local-SQLi/1.0", "Accept-Encoding": "identity"}) as response:
            body = bytearray()
            for chunk in response.iter_content(8192):
                body.extend(chunk)
                if len(body) > self.MAX_BYTES or time.monotonic() > self.deadline:
                    raise ScanIncomplete("Response exceeded the size or time limit.")
            headers = {k.lower(): v for k, v in response.headers.items()
                       if k.lower() not in {"content-encoding", "content-length", "transfer-encoding", "connection", "set-cookie"}}
            return {"status": response.status_code, "headers": headers, "body": bytes(body)}


def login_attempt(http, username, password):
    return http.request("POST", http.origin + LOGIN_PATH, data={"username": username, "password": password})


def looks_like_bypass(response) -> bool:
    if response["status"] not in (301, 302, 303, 307, 308):
        return False
    return "dashboard" in response["headers"].get("location", "").lower()


def run_scan(target_url: str) -> dict:
    origin = validate_target(target_url)
    started = datetime.now(timezone.utc).isoformat()
    result = {
        "module": MODULE, "status": "inconclusive", "title": "SQL Injection (Authentication Bypass)",
        "severity": None, "affected_url": origin + LOGIN_PATH, "started_at": started,
        "http_status": None, "tests": [], "evidence": {
            "parameter": "username", "payload": INJECTION_USERNAME, "method": "POST " + LOGIN_PATH,
        },
        "remediation": REMEDIATION, "impact": None, "limitation": LIMITATION,
    }
    http = SQLiHTTP(origin)
    try:
        control_username = "webguard_probe_" + uuid.uuid4().hex[:12]
        control = login_attempt(http, control_username, "definitely-wrong-" + uuid.uuid4().hex[:8])
        result["tests"].append("control_login_with_random_wrong_credentials")
        result["evidence"]["control_status"] = control["status"]
        if looks_like_bypass(control):
            raise ScanIncomplete("The control login with random credentials unexpectedly succeeded; "
                                  "the result cannot be attributed to the injection payload.")
        if control["status"] != 200:
            raise ScanIncomplete(f"Control login did not return HTTP 200 (got {control['status']}).")
        result["http_status"] = control["status"]

        tested = login_attempt(http, INJECTION_USERNAME, "irrelevant-" + uuid.uuid4().hex[:8])
        result["tests"].append("boolean_auth_bypass_login")
        result["evidence"]["test_status"] = tested["status"]
        result["evidence"]["test_location"] = tested["headers"].get("location", "Not supplied")

        if looks_like_bypass(tested):
            result.update(status="confirmed", severity="critical",
                          impact="Submitting \"' OR '1'='1' -- \" as the username logged in without a valid "
                                 "password, meaning untrusted input reaches the SQL query unescaped.")
            result["evidence"]["outcome"] = (f"Control login returned HTTP {control['status']} (failed as expected); "
                                              f"the injection payload returned HTTP {tested['status']} with "
                                              f"Location: {tested['headers'].get('location')}.")
        else:
            result["status"] = "not_detected"
            result["evidence"]["outcome"] = ("The injection payload did not produce a redirect to the "
                                              "dashboard; the login endpoint appears to reject it like any "
                                              "other invalid username.")
    except (requests.RequestException, ScanIncomplete) as error:
        result["evidence"]["outcome"] = str(error) if isinstance(error, ScanIncomplete) else "Cannot reach the local test website within the request timeout."
    finally:
        http.close()
    result["completed_at"] = datetime.now(timezone.utc).isoformat()
    result["evidence"]["local_http_requests"] = http.count
    return result
