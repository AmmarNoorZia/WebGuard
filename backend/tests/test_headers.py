"""Security misconfiguration (missing HTTP security header) detection."""
from scanners import headers


ORIGIN = "http://127.0.0.1:5001"


def response(extra_headers=None, status=200):
    base = {"content-type": "text/html"}
    base.update(extra_headers or {})
    return {"status": status, "headers": base, "body": b"<html></html>"}


def configure(monkeypatch, home, login=None):
    pages = {"/": home, "/login": login if login is not None else home}

    def fake_get(self, url):
        path = url[len(self.origin):] or "/"
        self.count += 1
        return pages[path]

    monkeypatch.setattr(headers.HeadersHTTP, "get", fake_get)


def test_confirms_when_both_required_headers_absent(monkeypatch):
    configure(monkeypatch, response())
    result = headers.run_scan(ORIGIN)
    assert result["status"] == "confirmed"
    assert result["severity"] == "medium"
    assert set(result["evidence"]["responses"]["/"]["missing_headers"]) == {
        "Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options (or a frame-ancestors directive)",
    }


def test_not_detected_when_all_baseline_headers_present(monkeypatch):
    secure = response({
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "no-referrer",
    })
    configure(monkeypatch, secure)
    result = headers.run_scan(ORIGIN)
    assert result["status"] == "not_detected"
    assert result["evidence"]["responses"]["/"]["missing_headers"] == []


def test_frame_ancestors_in_csp_counts_as_frame_protection(monkeypatch):
    secure_via_csp = response({
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff",
    })
    configure(monkeypatch, secure_via_csp)
    result = headers.run_scan(ORIGIN)
    assert "X-Frame-Options (or a frame-ancestors directive)" not in result["evidence"]["responses"]["/"]["missing_headers"]


def test_confirms_when_only_one_page_is_missing_headers(monkeypatch):
    secure = response({
        "content-security-policy": "default-src 'self'",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
    })
    configure(monkeypatch, home=secure, login=response())
    result = headers.run_scan(ORIGIN)
    assert result["status"] == "confirmed"
    assert result["evidence"]["responses"]["/login"]["missing_headers"]


def test_inconclusive_when_home_page_unreachable(monkeypatch):
    configure(monkeypatch, response(status=500))
    result = headers.run_scan(ORIGIN)
    assert result["status"] == "inconclusive"
