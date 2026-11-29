import base64
import importlib
import os

os.environ["RESOLVER_API_KEY"] = "test-secret"
os.environ["ALLOWED_DOMAINS"] = "justonestudio.com, example.test"
import app as app_module
importlib.reload(app_module)

from fastapi.testclient import TestClient

client = TestClient(app_module.app)
AUTH = {"Authorization": "Bearer test-secret"}


def enc(origin: str) -> str:
    return base64.b64encode(origin.encode()).decode().replace("=", ".")


def anchor(origin: str, host: str = "www.google.com") -> str:
    return f"https://{host}/recaptcha/api2/anchor?ar=1&k=test-key&co={enc(origin)}&size=invisible"


def test_health():
    body = client.get("/health").json()
    assert body["status"] == "ok"
    assert body["allowed_domains"] == ["justonestudio.com", "example.test"]


def test_requires_api_key():
    assert client.post("/v1/resolve", json={"anchor_url": anchor("https://justonestudio.com:443")}).status_code == 401


def test_rejects_other_domain_before_solver():
    response = client.post("/v1/resolve", headers=AUTH, json={"anchor_url": anchor("https://shopcutu.com.vn:443")})
    assert response.status_code == 400
    assert "not authorized" in response.json()["detail"]


def test_accepts_exact_domain_and_subdomain():
    assert app_module.validate_anchor_url(anchor("https://justonestudio.com:443")) == "https://justonestudio.com:443"
    assert app_module.validate_anchor_url(anchor("https://staging.justonestudio.com:443")) == "https://staging.justonestudio.com:443"
    assert app_module.validate_anchor_url(anchor("https://api.example.test:443")) == "https://api.example.test:443"


def test_rejects_domain_suffix_trick():
    for origin in ("https://eviljustonestudio.com:443", "https://justonestudio.com.evil.test:443"):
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
