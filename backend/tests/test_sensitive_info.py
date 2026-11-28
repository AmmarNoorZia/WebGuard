"""Sensitive Information Exposure detection."""
from scanners import sensitive_info as si


ORIGIN = "http://127.0.0.1:5002"


def not_found():
    return {"status": 404, "headers": {"content-type": "text/html"}, "body": b"<html>Page not found.</html>"}


def exposed(body=b"SECRET_KEY=fake-not-real\n", content_type="text/plain"):
    return {"status": 200, "headers": {"content-type": content_type}, "body": body}


def configure(monkeypatch, exposed_paths=()):
    exposed_paths = set(exposed_paths)

    def fake_get(self, url):
        path = url[len(self.origin):]
        self.count += 1
        return exposed(body=f"fake content for {path}".encode()) if path in exposed_paths else not_found()

    monkeypatch.setattr(si.SensitiveInfoHTTP, "get", fake_get)


def test_not_detected_when_everything_404s(monkeypatch):
    configure(monkeypatch)
    result = si.run_scan(ORIGIN)
    assert result["status"] == "not_detected"
    assert all(not v["exposed"] for v in result["evidence"]["responses"].values())


def test_confirms_exposed_env_file(monkeypatch):
    configure(monkeypatch, exposed_paths={"/.env"})
    result = si.run_scan(ORIGIN)
    assert result["status"] == "confirmed"
    assert result["severity"] == "high"
    assert result["affected_url"] == ORIGIN + "/.env"
    assert result["evidence"]["responses"]["/.env"]["exposed"] is True
    assert "excerpt" in result["evidence"]["responses"]["/.env"]


def test_confirms_multiple_exposed_files(monkeypatch):
    configure(monkeypatch, exposed_paths={"/.env", "/backup.sql", "/config.ini"})
    result = si.run_scan(ORIGIN)
    assert result["status"] == "confirmed"
    outcome = result["evidence"]["outcome"]
    assert "/.env" in outcome and "/backup.sql" in outcome and "/config.ini" in outcome


def test_checked_candidate_list_is_fixed_and_small(monkeypatch):
    configure(monkeypatch)
    result = si.run_scan(ORIGIN)
    assert result["evidence"]["checked_paths"] == [f"/{name}" for name in si.CANDIDATES]
    assert len(si.CANDIDATES) <= 10


def test_inconclusive_when_site_unreachable(monkeypatch):
    import requests

    def raise_conn_error(self, url):
        raise requests.ConnectionError("refused")

    monkeypatch.setattr(si.SensitiveInfoHTTP, "get", raise_conn_error)
    result = si.run_scan(ORIGIN)
    assert result["status"] == "inconclusive"
