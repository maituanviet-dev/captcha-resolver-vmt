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


@pytest.fixture
def sitekey_auth(v2_auth, monkeypatch):
    monkeypatch.setenv("ENABLE_TURNSTILE_SITEKEY_EXPERIMENT", "1")
    return v2_auth


def test_sitekey_experiment_is_opt_in(monkeypatch, v2_auth):
    monkeypatch.delenv("ENABLE_TURNSTILE_SITEKEY_EXPERIMENT", raising=False)
    solver = AsyncMock()
    monkeypatch.setattr(app_module, "_solve_turnstile_sitekey", solver)
    response = client.post("/v1/resolve/turnstile-sitekey", headers=v2_auth,
                           json={"url": "https://example.test", "sitekey": "test-key"})
    assert response.status_code == 503
    solver.assert_not_awaited()


def test_sitekey_requires_auth(sitekey_auth):
    response = client.post("/v1/resolve/turnstile-sitekey",
                           json={"url": "https://example.test", "sitekey": "test-key"})
    assert response.status_code == 401


@pytest.mark.parametrize("solved,token", [(True, "sitekey-token"), (False, None)])
def test_sitekey_response_and_options(monkeypatch, sitekey_auth, solved, token):
    solver = AsyncMock(return_value=SimpleNamespace(is_solved=solved, response_token=token))
    monkeypatch.setattr(app_module, "_solve_turnstile_sitekey", solver)
    payload = {"url": "https://example.test/form", "sitekey": "test-key",
               "action": "submit", "cdata": "test-context", "timeout": 10}
    response = client.post("/v1/resolve/turnstile-sitekey", headers=sitekey_auth, json=payload)
    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"solved", "token", "origin", "elapsed_ms"}
    assert body["solved"] is solved
    assert body["token"] == token
    assert body["origin"] == "https://example.test"
    assert isinstance(body["elapsed_ms"], int) and body["elapsed_ms"] >= 0
    solver.assert_awaited_once_with(**payload)


@pytest.mark.parametrize("payload,status", [
    ({"url": "https://example.test"}, 422),
    ({"url": "https://example.test", "sitekey": ""}, 422),
    ({"url": "https://example.test", "sitekey": "key", "timeout": 61}, 422),
    ({"url": "https://example.test", "sitekey": "key", "timeout": 2}, 422),
    ({"url": "http://example.test", "sitekey": "key"}, 400),
    ({"url": "https://127.0.0.1", "sitekey": "key"}, 400),
    ({"url": "https://example.test:bad", "sitekey": "key"}, 400),
])
def test_sitekey_rejects_invalid_request(monkeypatch, sitekey_auth, payload, status):
    solver = AsyncMock()
    monkeypatch.setattr(app_module, "_solve_turnstile_sitekey", solver)
    response = client.post("/v1/resolve/turnstile-sitekey", headers=sitekey_auth, json=payload)
    assert response.status_code == status
    solver.assert_not_awaited()


@pytest.mark.parametrize("error,status,detail", [
    (RuntimeError("private upstream info"), 502, "Resolver failed: RuntimeError"),
    (asyncio.TimeoutError(), 504, "Turnstile sitekey experiment timed out"),
])
def test_sitekey_surfaces_sanitized_errors(
    monkeypatch, sitekey_auth, error, status, detail,
):
    monkeypatch.setattr(app_module, "_solve_turnstile_sitekey", AsyncMock(side_effect=error))
    response = client.post("/v1/resolve/turnstile-sitekey", headers=sitekey_auth,
                           json={"url": "https://example.test", "sitekey": "key"})
    assert response.status_code == status
    assert response.json() == {"detail": detail}


def test_sitekey_shares_rate_limit(monkeypatch, sitekey_auth):
    monkeypatch.setattr(app_module, "RATE_LIMIT", 1)
    result = SimpleNamespace(is_solved=False, response_token=None)
    monkeypatch.setattr(app_module, "_solve_turnstile", AsyncMock(return_value=result))
    solver = AsyncMock(return_value=result)
    monkeypatch.setattr(app_module, "_solve_turnstile_sitekey", solver)
    assert client.post("/v1/resolve/turnstile", headers=sitekey_auth,
                       json={"url": "https://example.test"}).status_code == 200
    assert client.post("/v1/resolve/turnstile-sitekey", headers=sitekey_auth,
                       json={"url": "https://example.test", "sitekey": "key"}).status_code == 429
    solver.assert_not_awaited()


@pytest.fixture
def sitekey_browser(monkeypatch):
    import sitekey_turnstile as module

    widget = SimpleNamespace(click=AsyncMock())
    page = SimpleNamespace(
        route=AsyncMock(), goto=AsyncMock(), eval_on_selector=AsyncMock(),
        locator=MagicMock(return_value=widget),
        input_value=AsyncMock(return_value="test-token"),
    )
    context = SimpleNamespace(new_page=AsyncMock(return_value=page))
    browser = SimpleNamespace(new_context=AsyncMock(return_value=context), close=AsyncMock())
    chromium = SimpleNamespace(launch=AsyncMock(return_value=browser))
    manager = MagicMock()
    manager.__aenter__ = AsyncMock(return_value=SimpleNamespace(chromium=chromium))
    manager.__aexit__ = AsyncMock(return_value=False)
    monkeypatch.setattr(module, "async_playwright", lambda: manager)
    return module, page, widget, browser, chromium, manager


def test_sitekey_builds_safe_widget_and_preserves_url_query(sitekey_browser):
    from html.parser import HTMLParser

    module, page, widget, browser, chromium, manager = sitekey_browser
    key = 'key"><script>unexpected()</script>'
    action = 'submit" data-extra="bad'
    cdata = "<test>&\"'"
    result = asyncio.run(module.solve(
        "https://example.test/form?foo=a&bar=b#fragment", key, 10, action, cdata))
    assert result.is_solved
    assert result.response_token == "test-token"
    chromium.launch.assert_awaited_once_with(channel="chromium", headless=True)
    page.goto.assert_awaited_once_with("https://example.test/form/?foo=a&bar=b")
    pattern, handler = page.route.await_args.args
    assert pattern.fullmatch("https://example.test/form/?foo=a&bar=b")
    assert not pattern.fullmatch("https://other.test/form/?foo=a&bar=b")
    route = SimpleNamespace(fulfill=AsyncMock())
    asyncio.run(handler(route))
    tags = []

    class Parser(HTMLParser):
        def handle_starttag(self, tag, attrs):
            tags.append((tag, dict(attrs)))

    Parser().feed(route.fulfill.await_args.kwargs["body"])
    div = next(attrs for tag, attrs in tags if tag == "div")
    assert div == {"class": "cf-turnstile", "style": "background: white;",
                   "data-sitekey": key, "data-action": action, "data-cdata": cdata}
    assert sum(tag == "script" for tag, _ in tags) == 1
    page.eval_on_selector.assert_awaited_once_with(
        "//div[@class='cf-turnstile']", "el => el.style.width = '70px'"
    )
    widget.click.assert_not_awaited()
    browser.close.assert_awaited_once()
    manager.__aexit__.assert_awaited_once()


@pytest.mark.parametrize("input_ready", [True, False])
def test_sitekey_retries_pending_input_then_returns_token(sitekey_browser, input_ready):
    module, page, widget, browser, _, _ = sitekey_browser
    pending = "" if input_ready else module.BrowserTimeoutError("input not ready")
    page.input_value.side_effect = [pending, "test-token"]
    result = asyncio.run(module.solve("https://example.test", "key", 10))
    assert result.response_token == "test-token"
    if input_ready:
        widget.click.assert_awaited_once_with(timeout=1000)
    else:
        widget.click.assert_not_awaited()
    browser.close.assert_awaited_once()


def test_sitekey_exhaustion_returns_unsolved_and_closes_browser(sitekey_browser):
    module, page, widget, browser, _, _ = sitekey_browser
    page.input_value.return_value = ""
    widget.click.side_effect = module.BrowserTimeoutError("widget not ready")
    result = asyncio.run(module.solve("https://example.test", "key", 15))
    assert not result.is_solved
    assert result.response_token is None
    browser.close.assert_awaited_once()


def test_sitekey_deadline_cancels_work_and_closes_browser(sitekey_browser):
    module, page, _, browser, _, manager = sitekey_browser
    cancelled = []

    async def never_finishes(*args, **kwargs):
        try:
            await asyncio.Event().wait()
        finally:
            cancelled.append(True)

    page.goto.side_effect = never_finishes
    with pytest.raises(asyncio.TimeoutError):
        asyncio.run(module.solve("https://example.test", "key", 0.02))
    assert cancelled == [True]
    browser.close.assert_awaited_once()
    manager.__aexit__.assert_awaited_once()


def test_sitekey_navigation_errors_are_not_swallowed(sitekey_browser):
    module, page, _, browser, _, manager = sitekey_browser
    page.goto.side_effect = RuntimeError("navigation failed")
    with pytest.raises(RuntimeError, match="navigation failed"):
        asyncio.run(module.solve("https://example.test", "key", 10))
    browser.close.assert_awaited_once()
    manager.__aexit__.assert_awaited_once()
