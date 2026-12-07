"""Noncommercial adaptation of Theyka/Turnstile-Solver's api_solver.py.

Source: https://github.com/Theyka/Turnstile-Solver/tree/a1fca97759defd2d6438ee05c3b09b887b8081e4
License: https://creativecommons.org/licenses/by-nc/4.0/
Changes: per-request browser cleanup, escaped HTML, a processing deadline,
explicit retry logging, and removal of IP lookup and token persistence.
See THIRD_PARTY_NOTICES.txt.
"""

from __future__ import annotations

import asyncio
import logging
import re
from html import escape
from urllib.parse import urlparse

from patchright.async_api import Route, async_playwright
from patchright.async_api import TimeoutError as BrowserTimeoutError
from pypasser.structs import SolverResult

from turnstile_proxy import get_turnstile_proxy

logger = logging.getLogger(__name__)


async def _run(
    url: str, sitekey: str, action: str | None, cdata: str | None,
) -> SolverResult:
    proxy = get_turnstile_proxy()
    attributes = [f'data-sitekey="{escape(sitekey, quote=True)}"']
    if action is not None:
        attributes.append(f'data-action="{escape(action, quote=True)}"')
    if cdata is not None:
        attributes.append(f'data-cdata="{escape(cdata, quote=True)}"')
    html = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Turnstile Solver</title>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async></script>
</head><body><div class="cf-turnstile" style="background: white;"
{' '.join(attributes)}></div>
<p id="ip-display">Noncommercial widget test</p></body></html>"""
    parsed = urlparse(url)
    target_url = parsed._replace(
        path=parsed.path.rstrip("/") + "/", fragment=""
    ).geturl()

    async def serve_widget(route: Route) -> None:
        await route.fulfill(status=200, content_type="text/html", body=html)

    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch(
            channel="chromium", headless=True, proxy=proxy
        )
        try:
            context = await browser.new_context()
            page = await context.new_page()
            await page.route(re.compile("^" + re.escape(target_url) + "$"), serve_widget)
            await page.goto(target_url)
            await page.eval_on_selector(
                "//div[@class='cf-turnstile']", "el => el.style.width = '70px'"
            )
            widget = page.locator("//div[@class='cf-turnstile']")

            for _ in range(10):
                try:
                    token = await page.input_value(
                        "[name=cf-turnstile-response]", timeout=2000
                    )
                except BrowserTimeoutError:
                    logger.debug("Turnstile response input is not ready; retrying")
                else:
                    if token:
                        return SolverResult(is_solved=True, response_token=token)
                    try:
                        await widget.click(timeout=1000)
                    except BrowserTimeoutError:
                        logger.debug("Turnstile widget is not ready for click; retrying")
                await asyncio.sleep(0.5)
            return SolverResult(is_solved=False, response_token=None)
        finally:
            await browser.close()


async def solve(
    url: str,
    sitekey: str,
    timeout: float,
    action: str | None = None,
    cdata: str | None = None,
) -> SolverResult:
    return await asyncio.wait_for(_run(url, sitekey, action, cdata), timeout=timeout)
