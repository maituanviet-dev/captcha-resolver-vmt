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
    assert client.post("/v1/resolve", headers={"Authorization": "Bearer test-secret"}, json={"anchor_url": anchor("https://justonestudio.com:443")}).status_code == 401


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


def test_turnstile_requires_api_key():
    assert client.post("/v1/resolve/turnstile", json={"url": "https://example.test"}).status_code == 401


def test_turnstile_returns_token(monkeypatch):
    calls = {}

    async def fake(url, timeout):
        calls["args"] = (url, timeout)
        return type("Result", (), {"is_solved": True, "response_token": "cf-token"})()

    monkeypatch.setattr(app_module, "_requests", app_module.defaultdict(app_module.deque))
    monkeypatch.setattr(app_module, "_solve_turnstile", fake)
    response = client.post("/v1/resolve/turnstile", headers=AUTH, json={"url": "https://example.test/login", "timeout": 10})
    assert response.status_code == 200
    body = response.json()
    assert body["solved"] is True
    assert body["token"] == "cf-token"
    assert body["origin"] == "https://example.test"
    assert calls["args"] == ("https://example.test/login", 10)


def test_turnstile_non_string_token_becomes_null(monkeypatch):
    async def fake(url, timeout):
        return type("Result", (), {"is_solved": True, "response_token": None})()

    monkeypatch.setattr(app_module, "_requests", app_module.defaultdict(app_module.deque))
    monkeypatch.setattr(app_module, "_solve_turnstile", fake)
    response = client.post("/v1/resolve/turnstile", headers=AUTH, json={"url": "https://example.test"})
    assert response.status_code == 200
    assert response.json()["token"] is None


def test_turnstile_rejects_unsafe_urls(monkeypatch):
    monkeypatch.setattr(app_module, "_requests", app_module.defaultdict(app_module.deque))
    for url in ("http://example.test", "https://127.0.0.1", "https://localhost", "https://intranet", "https://example.test:8443", "https://user:pw@example.test"):
        response = client.post("/v1/resolve/turnstile", headers=AUTH, json={"url": url})
        assert response.status_code == 400, url


def test_turnstile_failure_returns_502(monkeypatch):
    async def fake(url, timeout):
        raise RuntimeError("secret detail")

    monkeypatch.setattr(app_module, "_requests", app_module.defaultdict(app_module.deque))
    monkeypatch.setattr(app_module, "_solve_turnstile", fake)
    response = client.post("/v1/resolve/turnstile", headers=AUTH, json={"url": "https://example.test"})
    assert response.status_code == 502
    assert "secret" not in response.text
