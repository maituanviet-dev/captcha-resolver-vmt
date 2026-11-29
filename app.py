"""Internal, allowlist-locked reCAPTCHA v3 test API.

Allowed origin domains are configured through the ALLOWED_DOMAINS environment
variable. The service never submits returned tokens to a target website.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import os
import time
from collections import defaultdict, deque
from typing import Annotated, Optional
from urllib.parse import parse_qs, urlparse

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from pydantic import BaseModel, Field
from pypasser.captcha import recaptcha

def _load_allowed_domains() -> tuple[str, ...]:
    raw = os.getenv("ALLOWED_DOMAINS", "")
    domains = tuple(
        dict.fromkeys(
            domain.strip().lower().rstrip(".")
            for domain in raw.split(",")
            if domain.strip()
        )
    )
    for domain in domains:
        if ":" in domain or "/" in domain or domain.startswith("."):
            raise RuntimeError("ALLOWED_DOMAINS must contain bare hostnames separated by commas")
    return domains


ALLOWED_DOMAINS = _load_allowed_domains()
GOOGLE_HOSTS = {"google.com", "www.google.com", "recaptcha.google.com"}
ANCHOR_PATHS = {"/recaptcha/api2/anchor", "/recaptcha/enterprise/anchor"}
MAX_URL_LENGTH = 8192
RATE_LIMIT = int(os.getenv("RATE_LIMIT_PER_MINUTE", "10"))
API_KEY = os.getenv("RESOLVER_API_KEY", "")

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
    if origin_url.scheme != "https" or origin_url.username or origin_url.password:
        raise ValueError("The authorized origin must use HTTPS")
    if origin_url.path not in ("", "/") or origin_url.query or origin_url.fragment:
        raise ValueError("co must encode an origin, not a full URL")
    if origin_url.port not in (None, 443):
        raise ValueError("Only HTTPS port 443 is allowed")
    if not ALLOWED_DOMAINS:
        raise ValueError("Server domain allowlist is not configured")
    if not any(
        origin_host == domain or origin_host.endswith("." + domain)
        for domain in ALLOWED_DOMAINS
    ):
        raise ValueError("Origin is not authorized by the server domain allowlist")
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


@app.get("/health")
async def health() -> dict[str, object]:
    return {
        "status": "ok" if API_KEY and ALLOWED_DOMAINS else "misconfigured",
        "allowed_domains": list(ALLOWED_DOMAINS),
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
