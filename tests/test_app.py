import base64
import importlib
import os

os.environ["RESOLVER_API_KEY"] = "test-secret"
os.environ["ALLOWED_DOMAINS"] = "invalid/configuration"
import app as app_module
importlib.reload(app_module)

from fastapi.testclient import TestClient

client = TestClient(app_module.app)
AUTH = {"Authorization": f"Bearer {app_module.API_KEY}"}


def enc(origin: str) -> str:
    return base64.b64encode(origin.encode()).decode().replace("=", ".")


def anchor(origin: str, host: str = "www.google.com") -> str:
    return f"https://{host}/recaptcha/api2/anchor?ar=1&k=test-key&co={enc(origin)}&size=invisible"


def test_health():
    body = client.get("/health").json()
    assert body["status"] == "ok"


def test_requires_api_key():
    assert client.post("/v1/resolve", json={"anchor_url": anchor("https://justonestudio.com:443")}).status_code == 401
    assert client.post("/v1/resolve", headers={"Authorization": "Bearer wrong-secret"}, json={"anchor_url": anchor("https://justonestudio.com:443")}).status_code == 401


def test_rate_limit_allows_60_requests_per_minute(monkeypatch):
    monkeypatch.setattr(app_module, "RATE_LIMIT", 60)
    monkeypatch.setattr(app_module, "_requests", app_module.defaultdict(app_module.deque))
    monkeypatch.setattr(app_module.recaptcha.v3, "solve", lambda **kwargs: type("Result", (), {"is_solved": True, "response_token": "test-token"})())
    payload = {"anchor_url": anchor("https://example.test")}

    for _ in range(60):
        assert client.post("/v1/resolve", headers=AUTH, json=payload).status_code == 200
    assert client.post("/v1/resolve", headers=AUTH, json=payload).status_code == 429


def test_accepts_other_domain(monkeypatch):
    class Result:
        is_solved = True
        response_token = "test-token"

    monkeypatch.setattr(app_module.recaptcha.v3, "solve", lambda **kwargs: Result())
    response = client.post("/v1/resolve", headers=AUTH, json={"anchor_url": anchor("https://shopcutu.com.vn:443")})
    assert response.status_code == 200
    assert response.json()["origin"] == "https://shopcutu.com.vn:443"
    assert response.json()["token"] == "test-token"


def test_accepts_exact_domain_and_subdomain():
    assert app_module.validate_anchor_url(anchor("https://justonestudio.com:443")) == "https://justonestudio.com:443"
    assert app_module.validate_anchor_url(anchor("https://staging.justonestudio.com:443")) == "https://staging.justonestudio.com:443"
    assert app_module.validate_anchor_url(anchor("https://api.example.test:443")) == "https://api.example.test:443"


def test_rejects_invalid_origins():
    for origin in ("http://example.test", "https://", "https://example.test:444", "https://example.test/path"):
        try:
            app_module.validate_anchor_url(anchor(origin))
            assert False, origin
        except ValueError:
            pass


def test_returns_mocked_token(monkeypatch):
    class Result:
        is_solved = True
        response_token = "test-token"

    monkeypatch.setattr(app_module.recaptcha.v3, "solve", lambda **kwargs: Result())
    response = client.post("/v1/resolve", headers=AUTH, json={"anchor_url": anchor("https://staging.justonestudio.com:443")})
    assert response.status_code == 200
    assert response.json()["token"] == "test-token"

def configure_turnstile(monkeypatch):
    monkeypatch.setattr(app_module, "TURNSTILE_SECRET_KEY", "test-turnstile-secret")
    monkeypatch.setattr(app_module, "TURNSTILE_ALLOWED_HOSTNAMES", {"allowed.example"})
    monkeypatch.setattr(app_module, "TURNSTILE_ALLOWED_ACTIONS", {"order"})
    monkeypatch.setattr(app_module, "_requests", app_module.defaultdict(app_module.deque))

def test_turnstile_verify_requires_configuration(monkeypatch):
    monkeypatch.setattr(app_module, "TURNSTILE_SECRET_KEY", "")
    monkeypatch.setattr(app_module, "TURNSTILE_ALLOWED_HOSTNAMES", set())
    response = client.post("/v1/turnstile/verify", headers=AUTH, json={"token": "token"})
    assert response.status_code == 503

def test_turnstile_verify_accepts_allowlisted_hostname_and_action(monkeypatch):
    configure_turnstile(monkeypatch)
    monkeypatch.setattr(app_module, "_post_turnstile_siteverify", lambda token, remote_ip: {
        "success": True,
        "hostname": "allowed.example",
        "action": "order",
        "challenge_ts": "2026-12-05T00:00:00Z",
        "error-codes": [],
    })
    response = client.post("/v1/turnstile/verify", headers=AUTH, json={
        "token": "test-token", "remote_ip": "203.0.113.10", "expected_action": "order"
    })
    assert response.status_code == 200
    assert response.json()["success"] is True
    assert response.json()["hostname"] == "allowed.example"
    assert response.json()["action"] == "order"

def test_turnstile_verify_rejects_non_allowlisted_hostname(monkeypatch):
    configure_turnstile(monkeypatch)
    monkeypatch.setattr(app_module, "_post_turnstile_siteverify", lambda token, remote_ip: {
        "success": True, "hostname": "evil.example", "action": "order", "error-codes": []
    })
    response = client.post("/v1/turnstile/verify", headers=AUTH, json={"token": "test-token"})
    assert response.status_code == 403

def test_turnstile_verify_rejects_non_allowlisted_action(monkeypatch):
    configure_turnstile(monkeypatch)
    monkeypatch.setattr(app_module, "_post_turnstile_siteverify", lambda token, remote_ip: {
        "success": True, "hostname": "allowed.example", "action": "admin", "error-codes": []
    })
    response = client.post("/v1/turnstile/verify", headers=AUTH, json={"token": "test-token"})
    assert response.status_code == 403

def test_turnstile_verify_rejects_expected_action_before_upstream(monkeypatch):
    configure_turnstile(monkeypatch)
    response = client.post("/v1/turnstile/verify", headers=AUTH, json={
        "token": "test-token", "expected_action": "admin"
    })
    assert response.status_code == 403
