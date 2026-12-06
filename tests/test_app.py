import base64
import importlib
import os
import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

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


@pytest.fixture
def v2_auth(monkeypatch):
    monkeypatch.setattr(app_module, "API_KEY", "test-secret")
    monkeypatch.setattr(app_module, "_requests", app_module.defaultdict(app_module.deque))
    return {"Authorization": "Bearer test-secret"}


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer wrong-key"}])
def test_recaptcha_v2_requires_auth(v2_auth, headers):
    response = client.post("/v1/resolve/recaptcha-v2", headers=headers,
                           json={"url": "https://example.test/form"})
    assert response.status_code == 401


@pytest.mark.parametrize("solved,token", [(True, "v2-token"), (False, None), (True, "")])
def test_recaptcha_v2_response(monkeypatch, v2_auth, solved, token):
    solver = AsyncMock(return_value=SimpleNamespace(is_solved=solved, response_token=token))
    monkeypatch.setattr(app_module, "_solve_recaptcha_v2", solver)
    response = client.post("/v1/resolve/recaptcha-v2", headers=v2_auth,
                           json={"url": "https://example.test/form"})
    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"solved", "token", "origin", "elapsed_ms"}
    assert body["solved"] is solved
    assert body["token"] == (token or None)
    assert body["origin"] == "https://example.test"
    assert isinstance(body["elapsed_ms"], int) and body["elapsed_ms"] >= 0
    solver.assert_awaited_once_with("https://example.test/form", 30)


@pytest.mark.parametrize("url", [
    "http://example.test", "https://127.0.0.1", "https://localhost",
    "https://intranet", "https://example.test:8443", "https://example.test:bad",
])
def test_recaptcha_v2_rejects_url(monkeypatch, v2_auth, url):
    solver = AsyncMock()
    monkeypatch.setattr(app_module, "_solve_recaptcha_v2", solver)
    response = client.post("/v1/resolve/recaptcha-v2", headers=v2_auth, json={"url": url})
    assert response.status_code == 400
    solver.assert_not_awaited()


@pytest.mark.parametrize("timeout,status", [(2.99, 422), (3, 200), (60, 200), (60.01, 422)])
def test_recaptcha_v2_timeout_bounds(monkeypatch, v2_auth, timeout, status):
    solver = AsyncMock(return_value=SimpleNamespace(is_solved=True, response_token="token"))
    monkeypatch.setattr(app_module, "_solve_recaptcha_v2", solver)
    response = client.post("/v1/resolve/recaptcha-v2", headers=v2_auth,
                           json={"url": "https://example.test", "timeout": timeout})
    assert response.status_code == status
    if status == 200:
        solver.assert_awaited_once_with("https://example.test", timeout)
    else:
        solver.assert_not_awaited()


def test_recaptcha_v2_failure_is_sanitized(monkeypatch, v2_auth):
    monkeypatch.setattr(app_module, "_solve_recaptcha_v2",
                        AsyncMock(side_effect=RuntimeError("private upstream details")))
    response = client.post("/v1/resolve/recaptcha-v2", headers=v2_auth,
                           json={"url": "https://example.test"})
    assert response.status_code == 502
    assert response.json() == {"detail": "Resolver failed: RuntimeError"}


def test_recaptcha_v2_shares_rate_limit(monkeypatch, v2_auth):
    monkeypatch.setattr(app_module, "RATE_LIMIT", 1)
    solver = AsyncMock(return_value=SimpleNamespace(is_solved=False, response_token=None))
    monkeypatch.setattr(app_module, "_solve_turnstile", solver)
    monkeypatch.setattr(app_module, "_solve_recaptcha_v2", solver)
    payload = {"url": "https://example.test"}
    assert client.post("/v1/resolve/turnstile", headers=v2_auth, json=payload).status_code == 200
    assert client.post("/v1/resolve/recaptcha-v2", headers=v2_auth, json=payload).status_code == 429
    assert solver.await_count == 1


@pytest.mark.parametrize("solver_name", ["turnstile", "recaptcha_v2"])
@pytest.mark.parametrize("failure", [None, "navigation", "solver"])
def test_browser_solver_wiring_and_cleanup(monkeypatch, solver_name, failure):
    import playwright.async_api as playwright_api

    page = SimpleNamespace(goto=AsyncMock())
    browser = SimpleNamespace(new_page=AsyncMock(return_value=page), close=AsyncMock())
    chromium = SimpleNamespace(launch=AsyncMock(return_value=browser))
    context = MagicMock()
    context.__aenter__ = AsyncMock(return_value=SimpleNamespace(chromium=chromium))
    context.__aexit__ = AsyncMock(return_value=False)
    monkeypatch.setattr(playwright_api, "async_playwright", lambda: context)
    result = SimpleNamespace(is_solved=True, response_token="test-token")
    solver = AsyncMock(return_value=result)
    module = app_module.turnstile if solver_name == "turnstile" else app_module.recaptcha.v2
    monkeypatch.setattr(module, "asolve", solver)
    if failure == "navigation":
        page.goto.side_effect = RuntimeError("navigation failure")
    elif failure == "solver":
        solver.side_effect = RuntimeError("solver failure")
    invoke = getattr(app_module, f"_solve_{solver_name}")
    if failure:
        with pytest.raises(RuntimeError, match=failure):
            asyncio.run(invoke("https://example.test/form", 10))
    else:
        assert asyncio.run(invoke("https://example.test/form", 10)) is result
    chromium.launch.assert_awaited_once_with(headless=True)
    page.goto.assert_awaited_once_with(
        "https://example.test/form", wait_until="domcontentloaded", timeout=10000)
    if failure == "navigation":
        solver.assert_not_awaited()
    else:
        solver.assert_awaited_once_with(page, timeout=10)
    browser.close.assert_awaited_once()
    context.__aexit__.assert_awaited_once()
