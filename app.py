"""Internal reCAPTCHA v3 test API.

The service never submits returned tokens to a target website.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import time
from collections import defaultdict, deque
from typing import Annotated, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urlparse
from urllib.request import Request as UrlRequest, urlopen

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from pydantic import BaseModel, Field
from pypasser.captcha import recaptcha


GOOGLE_HOSTS = {"google.com", "www.google.com", "recaptcha.google.com"}
ANCHOR_PATHS = {"/recaptcha/api2/anchor", "/recaptcha/enterprise/anchor"}
MAX_URL_LENGTH = 8192
RATE_LIMIT = int(os.getenv("RATE_LIMIT_PER_MINUTE", "60"))
API_KEY = os.getenv("RESOLVER_API_KEY", "")
TURNSTILE_SECRET_KEY = os.getenv("TURNSTILE_SECRET_KEY", "")
TURNSTILE_SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
TURNSTILE_ALLOWED_HOSTNAMES = {
    value.strip().lower().rstrip(".")
    for value in os.getenv("TURNSTILE_ALLOWED_HOSTNAMES", "").split(",")
    if value.strip()
}
TURNSTILE_ALLOWED_ACTIONS = {
    value.strip()
    for value in os.getenv("TURNSTILE_ALLOWED_ACTIONS", "").split(",")
    if value.strip()
}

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


class ResolveResponse(BaseModel):
    solved: bool
    token: Optional[str]
    origin: str
    elapsed_ms: int

class TurnstileVerifyRequest(BaseModel):
    token: str = Field(min_length=1, max_length=4096)
    remote_ip: Optional[str] = Field(default=None, max_length=64)
    expected_action: Optional[str] = Field(default=None, min_length=1, max_length=128)

class TurnstileVerifyResponse(BaseModel):
    success: bool
    hostname: Optional[str]
    action: Optional[str]
    challenge_ts: Optional[str]
    error_codes: list[str]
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


def _post_turnstile_siteverify(token: str, remote_ip: Optional[str]) -> dict[str, object]:
    form = {"secret": TURNSTILE_SECRET_KEY, "response": token}
    if remote_ip:
        form["remoteip"] = remote_ip
    request = UrlRequest(
        TURNSTILE_SITEVERIFY_URL,
        data=urlencode(form).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=10) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (HTTPError, URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise RuntimeError("Turnstile Siteverify request failed") from exc
    if not isinstance(payload, dict):
        raise RuntimeError("Invalid Turnstile Siteverify response")
    return payload

@app.get("/health")
async def health() -> dict[str, object]:
    return {
        "status": "ok" if API_KEY else "misconfigured",
        "turnstile_configured": bool(TURNSTILE_SECRET_KEY and TURNSTILE_ALLOWED_HOSTNAMES),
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


@app.post("/v1/turnstile/verify", response_model=TurnstileVerifyResponse)
async def verify_turnstile(
    payload: TurnstileVerifyRequest,
    _: str = Depends(authenticate),
) -> TurnstileVerifyResponse:
    if not TURNSTILE_SECRET_KEY or not TURNSTILE_ALLOWED_HOSTNAMES:
        raise HTTPException(status_code=503, detail="Turnstile verification is not configured")
    if payload.expected_action and TURNSTILE_ALLOWED_ACTIONS and payload.expected_action not in TURNSTILE_ALLOWED_ACTIONS:
        raise HTTPException(status_code=403, detail="Turnstile action is not allowlisted")

    started = time.monotonic()
    try:
        result = await asyncio.to_thread(_post_turnstile_siteverify, payload.token, payload.remote_ip)
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    hostname = str(result.get("hostname") or "").lower().rstrip(".") or None
    action = str(result.get("action") or "") or None
    error_codes = result.get("error-codes") or []
    if not isinstance(error_codes, list):
        error_codes = ["invalid-siteverify-response"]

    if hostname not in TURNSTILE_ALLOWED_HOSTNAMES:
        raise HTTPException(status_code=403, detail="Turnstile hostname is not allowlisted")
    if TURNSTILE_ALLOWED_ACTIONS and action not in TURNSTILE_ALLOWED_ACTIONS:
        raise HTTPException(status_code=403, detail="Turnstile action is not allowlisted")
    if payload.expected_action and action != payload.expected_action:
        raise HTTPException(status_code=400, detail="Turnstile action does not match expected_action")

    return TurnstileVerifyResponse(
        success=bool(result.get("success")),
        hostname=hostname,
        action=action,
        challenge_ts=str(result.get("challenge_ts") or "") or None,
        error_codes=[str(code) for code in error_codes],
        elapsed_ms=round((time.monotonic() - started) * 1000),
    )
