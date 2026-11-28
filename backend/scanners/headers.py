"""Security misconfiguration test: passive inspection of baseline HTTP response
headers on the team's two loopback labs.

Only GET / and GET /login are requested - the same two publicly reachable pages
on both dummy sites. No payload is ever sent; this module never writes data and
never follows a redirect.
"""
from __future__ import annotations

from datetime import datetime, timezone

import requests

from .xss_reflected import LocalHTTP, ScanIncomplete, validate_target

MODULE = "headers"
CHECKED_PATHS = ("/", "/login")
LIMITATION = ("This test inspects response headers on / and /login only. Not detected does not prove every "
              "response on the site carries safe headers, and it does not test HSTS over plain HTTP.")
REMEDIATION = ("Send Content-Security-Policy and X-Content-Type-Options: nosniff on every response, and block "
               "framing with X-Frame-Options: DENY or an equivalent frame-ancestors directive. Add "
               "Strict-Transport-Security once the site is served over HTTPS, set Referrer-Policy, and avoid "
               "advertising exact server/framework versions in the Server header.")

# header -> human label shown in evidence/report when missing.
REQUIRED_HEADERS = {
    "content-security-policy": "Content-Security-Policy",
    "x-content-type-options": "X-Content-Type-Options",
}
INSPECTED_HEADERS = (
    "content-security-policy", "x-content-type-options", "x-frame-options",
    "strict-transport-security", "referrer-policy", "server",
)


class HeadersHTTP(LocalHTTP):
    ALLOWED_REQUESTS = {"GET": set(CHECKED_PATHS)}


def missing_headers(headers: dict) -> list[str]:
    missing = [label for key, label in REQUIRED_HEADERS.items() if key not in headers]
    csp = headers.get("content-security-policy", "").lower()
    has_frame_protection = "x-frame-options" in headers or "frame-ancestors" in csp
    if not has_frame_protection:
        missing.append("X-Frame-Options (or a frame-ancestors directive)")
    return missing


def run_scan(target_url: str) -> dict:
    origin = validate_target(target_url)
    started = datetime.now(timezone.utc).isoformat()
    result = {
        "module": MODULE, "status": "inconclusive", "title": "Security Misconfiguration (Missing HTTP Security Headers)",
        "severity": None, "affected_url": origin + "/", "started_at": started,
        "http_status": None, "tests": [], "evidence": {"checked_paths": list(CHECKED_PATHS)},
        "remediation": REMEDIATION, "impact": None, "limitation": LIMITATION,
    }
    http = HeadersHTTP(origin)
    try:
        responses = {}
        for path in CHECKED_PATHS:
            response = http.get(origin + path)
            responses[path] = response
            result["tests"].append(f"headers_on_{path or '/'}")
        result["http_status"] = responses["/"]["status"]
        if responses["/"]["status"] != 200:
            raise ScanIncomplete("Home page did not return HTTP 200.")
        per_path = {}
        all_missing: set[str] = set()
        for path, response in responses.items():
            missing = missing_headers(response["headers"])
            per_path[path] = {
                "status": response["status"],
                "missing_headers": missing,
                "headers_present": {k: v for k, v in response["headers"].items() if k in INSPECTED_HEADERS},
            }
            all_missing.update(missing)
        result["evidence"]["responses"] = per_path
        result["evidence"]["server_header"] = responses["/"]["headers"].get("server") or "Not supplied"
        if all_missing:
            result.update(status="confirmed", severity="medium",
                          impact="Responses are missing baseline hardening headers, weakening defense in depth "
                                 "against clickjacking, MIME-sniffing and script injection if another flaw exists.")
            result["evidence"]["outcome"] = "Missing on at least one tested page: " + ", ".join(sorted(all_missing)) + "."
        else:
            result["status"] = "not_detected"
            result["evidence"]["outcome"] = "All tested baseline security headers were present on / and /login."
    except (requests.RequestException, ScanIncomplete) as error:
        result["evidence"]["outcome"] = str(error) if isinstance(error, ScanIncomplete) else "Cannot reach the local test website within the request timeout."
    finally:
        http.close()
    result["completed_at"] = datetime.now(timezone.utc).isoformat()
    result["evidence"]["local_http_requests"] = http.count
    return result
