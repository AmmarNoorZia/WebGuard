"""SQL Injection authentication-bypass detection on POST /login."""
import requests

from scanners import sqli


ORIGIN = "http://127.0.0.1:5001"


def login_fail():
    return {"status": 200, "headers": {"content-type": "text/html"}, "body": b"<html>Invalid username or password.</html>"}


def login_bypass():
    return {"status": 302, "headers": {"location": "/dashboard"}, "body": b""}


def configure(monkeypatch, *, control=None, injected=None):
    calls = []

    def fake_request(self, method, url, data=None):
        calls.append((method, url, data))
        self.count += 1
        username = (data or {}).get("username", "")
        if username == sqli.INJECTION_USERNAME:
            return injected if injected is not None else login_fail()
        return control if control is not None else login_fail()

    monkeypatch.setattr(sqli.SQLiHTTP, "request", fake_request)
    return calls


def test_confirms_boolean_auth_bypass(monkeypatch):
    configure(monkeypatch, control=login_fail(), injected=login_bypass())
    result = sqli.run_scan(ORIGIN)
    assert result["status"] == "confirmed"
    assert result["severity"] == "critical"
    assert result["evidence"]["test_location"] == "/dashboard"


def test_not_detected_for_parameterised_login(monkeypatch):
    configure(monkeypatch, control=login_fail(), injected=login_fail())
    result = sqli.run_scan(ORIGIN)
    assert result["status"] == "not_detected"


def test_inconclusive_when_control_login_itself_succeeds(monkeypatch):
    configure(monkeypatch, control=login_bypass(), injected=login_bypass())
    result = sqli.run_scan(ORIGIN)
    assert result["status"] == "inconclusive"


def test_inconclusive_when_control_login_errors(monkeypatch):
    configure(monkeypatch, control={"status": 500, "headers": {}, "body": b""}, injected=login_fail())
    result = sqli.run_scan(ORIGIN)
    assert result["status"] == "inconclusive"


def test_redirect_to_other_location_is_not_a_bypass(monkeypatch):
    other_redirect = {"status": 302, "headers": {"location": "/login"}, "body": b""}
    configure(monkeypatch, control=login_fail(), injected=other_redirect)
    result = sqli.run_scan(ORIGIN)
    assert result["status"] == "not_detected"


def test_inconclusive_on_connection_error(monkeypatch):
    def raise_conn_error(self, method, url, data=None):
        raise requests.ConnectionError("refused")

    monkeypatch.setattr(sqli.SQLiHTTP, "request", raise_conn_error)
    result = sqli.run_scan(ORIGIN)
    assert result["status"] == "inconclusive"
