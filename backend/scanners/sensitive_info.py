"""Sensitive Information Exposure test for the team's two loopback labs.

Requests a small, fixed allowlist of commonly leaked file names (environment
files, database backups, config files, VCS metadata). A path is only ever
flagged as exposed when the server actually returns HTTP 200 for it; every
other outcome (404, redirect, error) is treated as not exposed. No path is
guessed or brute-forced - this module checks a short, explicit list only.
"""
from __future__ import annotations

from datetime import datetime, timezone

import requests

from .xss_reflected import LocalHTTP, ScanIncomplete, validate_target

MODULE = "sensitive_info"
CANDIDATES = (
    ".env", "backup.sql", "config.ini", ".git/config", ".htaccess",
    "requirements.txt", "web.config", ".DS_Store",
)
EXCERPT_LENGTH = 160
LIMITATION = ("This test only checks the short, fixed list of file names above for an HTTP 200 response. It "
              "does not enumerate or guess other paths; a clean result here does not prove no sensitive file "
              "is reachable elsewhere on the site.")
REMEDIATION = ("Never serve environment files, database dumps, VCS metadata or config files from the web "
               "root. Keep secrets, backups and .git out of the deployed directory (or block them at the "
               "web server / reverse proxy), and return a generic 404 for any request to these paths.")


class SensitiveInfoHTTP(LocalHTTP):
    MAX_REQUESTS = len(CANDIDATES) + 2
    ALLOWED_REQUESTS = {"GET": {"/" + name for name in CANDIDATES}}


def run_scan(target_url: str) -> dict:
    origin = validate_target(target_url)
    started = datetime.now(timezone.utc).isoformat()
    result = {
        "module": MODULE, "status": "inconclusive", "title": "Sensitive Information Exposure",
        "severity": None, "affected_url": origin + "/", "started_at": started,
        "http_status": None, "tests": [], "evidence": {"checked_paths": [f"/{name}" for name in CANDIDATES]},
        "remediation": REMEDIATION, "impact": None, "limitation": LIMITATION,
    }
    http = SensitiveInfoHTTP(origin)
    checked = {}
    exposed = []
    try:
        reachable = False
        for name in CANDIDATES:
            path = "/" + name
            result["tests"].append(f"fetch_{path}")
            try:
                response = http.get(origin + path)
            except ScanIncomplete as error:
                checked[path] = {"status": None, "exposed": False, "note": str(error)}
                continue
            reachable = True
            is_exposed = response["status"] == 200
            entry = {"status": response["status"], "exposed": is_exposed,
                      "content_type": response["headers"].get("content-type", "Not supplied")}
            if is_exposed:
                excerpt = response["body"][:EXCERPT_LENGTH].decode("utf-8", errors="replace")
                entry["excerpt"] = excerpt
                exposed.append(path)
            checked[path] = entry
        if not reachable:
            raise ScanIncomplete("None of the checked paths returned a usable response within the request/time limit.")
        result["http_status"] = checked.get("/" + CANDIDATES[0], {}).get("status")
        result["evidence"]["responses"] = checked
        if exposed:
            result.update(status="confirmed", severity="high", affected_url=origin + exposed[0],
                          impact="Files that can reveal credentials, database contents or server configuration "
                                 "are reachable directly over HTTP.")
            result["evidence"]["outcome"] = "Exposed and reachable: " + ", ".join(exposed) + "."
        else:
            result["status"] = "not_detected"
            result["evidence"]["outcome"] = "None of the checked file names returned HTTP 200."
    except (requests.RequestException, ScanIncomplete) as error:
        result["evidence"]["outcome"] = str(error) if isinstance(error, ScanIncomplete) else "Cannot reach the local test website within the request timeout."
    finally:
        http.close()
    result["completed_at"] = datetime.now(timezone.utc).isoformat()
    result["evidence"]["local_http_requests"] = http.count
    return result
