"""Internal CAPTCHA test API.

The service never submits returned tokens to a target website.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import os
import time
from collections import defaultdict, deque
from typing import Annotated, Any, Awaitable, Callable, Optional
from urllib.parse import parse_qs, urlparse

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from playwright.async_api import Frame, Locator, Page, ProxySettings
from pydantic import BaseModel, Field
from pypasser.browsers.playwright import AsyncPlaywrightAdapter
from pypasser.captcha import recaptcha, turnstile
from pypasser.captcha.recaptcha.v2.flow import AUDIO_FRAME, CHECKBOX_FRAME, TOKEN_SELECTORS
from pypasser.structs import SolverResult

from sitekey_turnstile import solve as _solve_turnstile_sitekey
from turnstile_proxy import TurnstileProxyConfigurationError, get_turnstile_proxy

GOOGLE_HOSTS = {"google.com", "www.google.com", "recaptcha.google.com"}
ANCHOR_PATHS = {"/recaptcha/api2/anchor", "/recaptcha/enterprise/anchor"}
MAX_URL_LENGTH = 8192
RATE_LIMIT = int(os.getenv("RATE_LIMIT_PER_MINUTE", "60"))
API_KEY = "1da97dbf2c104a6c4031be29a9ab90cb9518738ce8bdad5d5567474d6fadab18"

app = FastAPI(
    title="Captcha Resolver VMT",
    version="0.1.0",
    docs_url=None if os.getenv("DISABLE_DOCS") == "1" else "/docs",
    redoc_url=None,
)
_requests: dict[str, deque[float]] = defaultdict(deque)
_rate_lock = asyncio.Lock()


class ResolveRequest(BaseModel):
    anchor_url: str = Field(min_length=20, max_length=MAX_URL_LENGTH)
    timeout: float = Field(default=20, ge=3, le=60)


class TurnstileRequest(BaseModel):
    url: str = Field(min_length=10, max_length=MAX_URL_LENGTH)
    timeout: float = Field(default=30, ge=3, le=60)


class RecaptchaV2Request(BaseModel):
    url: str = Field(min_length=10, max_length=MAX_URL_LENGTH)
    timeout: float = Field(default=30, ge=3, le=60)
    open_selector: Optional[str] = Field(default=None, min_length=1, max_length=512)


class TurnstileSitekeyRequest(BaseModel):
    url: str = Field(min_length=10, max_length=MAX_URL_LENGTH)
    sitekey: str = Field(min_length=1, max_length=128)
    action: Optional[str] = Field(default=None, min_length=1, max_length=32)
    cdata: Optional[str] = Field(default=None, min_length=1, max_length=255)
    timeout: float = Field(default=30, ge=3, le=60)


class ResolveResponse(BaseModel):
    solved: bool
    token: Optional[str]
    origin: str
    elapsed_ms: int


def _decode_origin(encoded: str) -> str:
    try:
        normalized = encoded.replace(".", "=")
        normalized += "=" * (-len(normalized) % 4)
        return base64.b64decode(normalized, validate=True).decode("utf-8")
    except Exception as exc:
        raise ValueError("Invalid co origin encoding") from exc


def validate_anchor_url(anchor_url: str) -> str:
    parsed = urlparse(anchor_url)
    host = (parsed.hostname or "").lower().rstrip(".")
    if parsed.scheme != "https" or host not in GOOGLE_HOSTS or parsed.port not in (None, 443):
        raise ValueError("Only an HTTPS Google reCAPTCHA anchor URL is accepted")
    if parsed.username or parsed.password or parsed.path not in ANCHOR_PATHS:
        raise ValueError("Unsupported reCAPTCHA anchor endpoint")

    query = parse_qs(parsed.query, keep_blank_values=True)
    if len(query.get("k", [])) != 1 or len(query.get("co", [])) != 1:
        raise ValueError("Anchor URL must contain exactly one k and one co parameter")

    origin = _decode_origin(query["co"][0])
    origin_url = urlparse(origin)
    origin_host = (origin_url.hostname or "").lower().rstrip(".")
    if origin_url.scheme != "https" or not origin_host or origin_url.username or origin_url.password:
        raise ValueError("The authorized origin must use HTTPS")
    if origin_url.path not in ("", "/") or origin_url.query or origin_url.fragment:
        raise ValueError("co must encode an origin, not a full URL")
    if origin_url.port not in (None, 443):
        raise ValueError("Only HTTPS port 443 is allowed")
    return origin


def validate_page_url(url: str) -> str:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    if parsed.scheme != "https" or not host or parsed.username or parsed.password:
        raise ValueError("Only an HTTPS page URL is accepted")
    if parsed.port not in (None, 443):
        raise ValueError("Only HTTPS port 443 is allowed")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if host == "localhost" or "." not in host:
            raise ValueError("Internal hosts are not allowed") from None
    else:
        raise ValueError("IP address hosts are not allowed")
    return f"https://{host}"


async def authenticate(
    request: Request,
    authorization: Annotated[Optional[str], Header()] = None,
) -> str:
    if not API_KEY:
        raise HTTPException(status_code=503, detail="Server API key is not configured")
    supplied = ""
    if authorization and authorization.startswith("Bearer "):
        supplied = authorization[7:]
    if not hmac.compare_digest(supplied, API_KEY):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized")

    client = request.client.host if request.client else "unknown"
    identity = hashlib.sha256(f"{client}:{supplied}".encode()).hexdigest()
    now = time.monotonic()
    async with _rate_lock:
        bucket = _requests[identity]
        while bucket and bucket[0] <= now - 60:
            bucket.popleft()
        if len(bucket) >= RATE_LIMIT:
            raise HTTPException(status_code=429, detail="Rate limit exceeded")
        bucket.append(now)
    return identity


@app.get("/health")
async def health() -> dict[str, object]:
    return {
        "status": "ok" if API_KEY else "misconfigured",
    }


@app.post("/v1/resolve", response_model=ResolveResponse)
async def resolve(payload: ResolveRequest, _: str = Depends(authenticate)) -> ResolveResponse:
    try:
        origin = validate_anchor_url(payload.anchor_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    started = time.monotonic()
    try:
        result = await asyncio.to_thread(
            recaptcha.v3.solve,
            anchor_url=payload.anchor_url,
            timeout=payload.timeout,
        )
    except Exception as exc:
        # Avoid leaking URLs, credentials, or upstream response details.
        raise HTTPException(status_code=502, detail=f"Resolver failed: {type(exc).__name__}") from exc

    return ResolveResponse(
        solved=bool(result.is_solved),
        token=result.response_token or None,
        origin=origin,
        elapsed_ms=round((time.monotonic() - started) * 1000),
    )


async def _solve_browser_captcha(
    url: str,
    timeout: float,
    solver: Callable[..., Awaitable[SolverResult]],
    *,
    proxy: ProxySettings | None = None,
) -> SolverResult:
    from playwright.async_api import async_playwright

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(headless=True, proxy=proxy)
        try:
            page = await browser.new_page()
            await page.goto(url, wait_until="domcontentloaded", timeout=timeout * 1000)
            return await solver(page, timeout=timeout)
        finally:
            await browser.close()


async def _solve_turnstile(url: str, timeout: float) -> SolverResult:
    return await _solve_browser_captcha(
        url, timeout, turnstile.asolve, proxy=get_turnstile_proxy()
    )


class RecaptchaWidgetError(RuntimeError):
    """The opened form does not identify a unique CAPTCHA widget."""


class _FormRecaptchaAdapter(AsyncPlaywrightAdapter):
    def __init__(self, page: Page, checkbox_frame: Frame, response: Locator) -> None:
        super().__init__(page)
        self.checkbox_frame = checkbox_frame
        self.response = response

    def _locator(self, css: str, frame: Any | None) -> Locator:
        if frame == CHECKBOX_FRAME:
            return self.checkbox_frame.locator(css)
        if frame == AUDIO_FRAME:
            return self.page.frame_locator(
                "iframe[src*='/recaptcha/'][src*='/bframe']:visible"
            ).locator(css)
        if frame is None and css in TOKEN_SELECTORS:
            return self.response
        return super()._locator(css, frame)

    async def attr(
        self, css: str, attribute: str, frame: Any | None = None, timeout: float = 10,
    ) -> str | None:
        # PyPasser uses zero for a probe; Playwright treats it as an infinite wait.
        return await super().attr(css, attribute, frame=frame, timeout=max(timeout, 0.1))


async def _solve_recaptcha_v2(
    url: str, timeout: float, open_selector: str | None = None,
) -> SolverResult:
    if open_selector is None:
        return await _solve_browser_captcha(url, timeout, recaptcha.v2.asolve)

    async def solve_opened_form(page: Page, timeout: float) -> SolverResult:
        await page.locator(open_selector).click(timeout=timeout * 1000)
        checkboxes = page.locator(f"{CHECKBOX_FRAME}:visible")
        await checkboxes.first.wait_for(state="visible", timeout=timeout * 1000)
        if await checkboxes.count() != 1:
            raise RecaptchaWidgetError("Opened form must expose exactly one reCAPTCHA widget")
        checkbox = checkboxes.first
        handle = await checkbox.element_handle()
        frame = await handle.content_frame() if handle is not None else None
        if frame is None:
            raise RecaptchaWidgetError("Opened reCAPTCHA frame is unavailable")
        response = checkbox.locator(
            "xpath=ancestor::*[.//textarea[@name='g-recaptcha-response']][1]"
        ).locator("textarea[name='g-recaptcha-response']")
        if await response.count() != 1:
            raise RecaptchaWidgetError("Opened widget must have exactly one response field")
        adapter = _FormRecaptchaAdapter(page, frame, response)
        return await recaptcha.v2.AsyncV2Solver(timeout=timeout).solve(adapter)

    return await _solve_browser_captcha(url, timeout, solve_opened_form)


@app.post("/v1/resolve/turnstile", response_model=ResolveResponse)
async def resolve_turnstile(
    payload: TurnstileRequest, _: str = Depends(authenticate)
) -> ResolveResponse:
    try:
        origin = validate_page_url(payload.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    started = time.monotonic()
    try:
        result = await _solve_turnstile(payload.url, payload.timeout)
    except TurnstileProxyConfigurationError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        # Avoid leaking URLs, credentials, or upstream response details.
        raise HTTPException(status_code=502, detail=f"Resolver failed: {type(exc).__name__}") from exc

    token = result.response_token
    return ResolveResponse(
        solved=bool(result.is_solved),
        token=token if isinstance(token, str) and token else None,
        origin=origin,
        elapsed_ms=round((time.monotonic() - started) * 1000),
    )


@app.post("/v1/resolve/recaptcha-v2", response_model=ResolveResponse)
async def resolve_recaptcha_v2(
    payload: RecaptchaV2Request, _: str = Depends(authenticate)
) -> ResolveResponse:
    try:
        origin = validate_page_url(payload.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    started = time.monotonic()
    try:
        if payload.open_selector is None:
            result = await _solve_recaptcha_v2(payload.url, payload.timeout)
        else:
            result = await _solve_recaptcha_v2(
                payload.url, payload.timeout, payload.open_selector
            )
    except RecaptchaWidgetError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        # Avoid leaking URLs, credentials, or upstream response details.
        raise HTTPException(status_code=502, detail=f"Resolver failed: {type(exc).__name__}") from exc

    token = result.response_token
    return ResolveResponse(
        solved=bool(result.is_solved),
        token=token if isinstance(token, str) and token else None,
        origin=origin,
        elapsed_ms=round((time.monotonic() - started) * 1000),
    )


@app.post("/v1/resolve/turnstile-sitekey", response_model=ResolveResponse)
async def resolve_turnstile_sitekey(
    payload: TurnstileSitekeyRequest, _: str = Depends(authenticate)
) -> ResolveResponse:
    if os.getenv("ENABLE_TURNSTILE_SITEKEY_EXPERIMENT") != "1":
        raise HTTPException(
            status_code=503,
            detail="Noncommercial Turnstile sitekey experiment is disabled",
        )
    try:
        origin = validate_page_url(payload.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    started = time.monotonic()
    try:
        result = await _solve_turnstile_sitekey(
            url=payload.url,
            sitekey=payload.sitekey,
            timeout=payload.timeout,
            action=payload.action,
            cdata=payload.cdata,
        )
    except TurnstileProxyConfigurationError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except asyncio.TimeoutError as exc:
        raise HTTPException(
            status_code=504, detail="Turnstile sitekey experiment timed out"
        ) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=502, detail=f"Resolver failed: {type(exc).__name__}"
        ) from exc

    token = result.response_token
    return ResolveResponse(
        solved=bool(result.is_solved),
        token=token if isinstance(token, str) and token else None,
        origin=origin,
        elapsed_ms=round((time.monotonic() - started) * 1000),
    )
