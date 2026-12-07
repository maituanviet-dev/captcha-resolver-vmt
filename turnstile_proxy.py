"""Server-side proxy configuration for Cloudflare browser requests."""

from __future__ import annotations

import json
import os
from threading import Lock
from urllib.parse import urlparse

from playwright.async_api import ProxySettings


class TurnstileProxyConfigurationError(ValueError):
    """Invalid proxy configuration; messages never include configured values."""


_pool_lock = Lock()
_pool_config: str | None = None
_pool: tuple[ProxySettings, ...] = ()
_next_proxy = 0


def _build_proxy(server: str, username: str, password: str) -> ProxySettings:
    try:
        parsed = urlparse(server)
        valid = (
            parsed.scheme in {"http", "https", "socks5"}
            and bool(parsed.hostname)
            and parsed.port != 0
            and parsed.username is None
            and parsed.password is None
            and parsed.path in {"", "/"}
            and not parsed.query
            and not parsed.fragment
        )
    except ValueError:
        valid = False
    if not valid:
        raise TurnstileProxyConfigurationError(
            "TURNSTILE_PROXY_SERVER must be an HTTP(S) or SOCKS5 URL without credentials"
        )
    if bool(username) != bool(password):
        raise TurnstileProxyConfigurationError(
            "TURNSTILE_PROXY_USERNAME and TURNSTILE_PROXY_PASSWORD must be set together"
        )
    if parsed.scheme == "socks5" and username:
        raise TurnstileProxyConfigurationError(
            "Authenticated SOCKS5 proxies are not supported by Chromium"
        )

    proxy: ProxySettings = {"server": parsed._replace(path="").geturl()}
    if username:
        proxy["username"] = username
        proxy["password"] = password
    return proxy


def _parse_pool(config: str) -> tuple[ProxySettings, ...]:
    try:
        data: object = json.loads(config)
    except json.JSONDecodeError:
        raise TurnstileProxyConfigurationError(
            "TURNSTILE_PROXY_POOL must be a nonempty JSON array of proxies"
        ) from None
    if not isinstance(data, list) or not data:
        raise TurnstileProxyConfigurationError(
            "TURNSTILE_PROXY_POOL must be a nonempty JSON array of proxies"
        )
    proxies = []
    for entry in data:
        if not isinstance(entry, dict) or not entry.keys() <= {
            "server", "username", "password",
        }:
            raise TurnstileProxyConfigurationError(
                "TURNSTILE_PROXY_POOL contains an invalid proxy entry"
            )
        server = entry.get("server")
        username = entry.get("username", "")
        password = entry.get("password", "")
        if (
            not isinstance(server, str)
            or not isinstance(username, str)
            or not isinstance(password, str)
        ):
            raise TurnstileProxyConfigurationError(
                "TURNSTILE_PROXY_POOL proxy fields must be strings"
            )
        proxies.append(_build_proxy(server, username, password))
    return tuple(proxies)


def get_turnstile_proxy() -> ProxySettings | None:
    """Select once per solve; a pool advances the shared round-robin cursor."""
    global _pool_config, _pool, _next_proxy

    pool_config = os.getenv("TURNSTILE_PROXY_POOL", "").strip()
    if pool_config:
        with _pool_lock:
            if pool_config != _pool_config:
                proxies = _parse_pool(pool_config)
                _pool = proxies
                _pool_config = pool_config
                _next_proxy = 0
            proxy = _pool[_next_proxy]
            _next_proxy = (_next_proxy + 1) % len(_pool)
            return proxy.copy()

    with _pool_lock:
        _pool_config = None
        _pool = ()
        _next_proxy = 0
    server = os.getenv("TURNSTILE_PROXY_SERVER", "").strip()
    username = os.getenv("TURNSTILE_PROXY_USERNAME", "")
    password = os.getenv("TURNSTILE_PROXY_PASSWORD", "")
    if not server:
        if username or password:
            raise TurnstileProxyConfigurationError(
                "TURNSTILE_PROXY_SERVER is required when proxy credentials are set"
            )
        return None
    return _build_proxy(server, username, password)
