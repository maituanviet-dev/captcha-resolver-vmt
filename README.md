# captcha-resolver-vmt

Internal CAPTCHA test API for reCAPTCHA v3, reCAPTCHA v2, and Turnstile.
The v3 endpoint validates the Google anchor URL and decoded `co` origin before
invoking PyPasser. The service does not submit returned tokens to a website.

## Local setup

PyPasser is installed from the [maituanviet-dev fork](https://github.com/maituanviet-dev/PyPasser),
pinned to commit `b724092f04b9c0a5f1bc9dc395a6a5a58be0d784` in `pyproject.toml`.
The Python import remains `pypasser`.

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
cp .env.example .env
uvicorn app:app --host 127.0.0.1 --port 8000
```

## Request

Set `RESOLVER_API_KEY` in your client shell to the fixed key configured in `app.py`.

```bash
curl -sS http://127.0.0.1:8000/v1/resolve \
  -H "Authorization: Bearer $RESOLVER_API_KEY" \
  -H 'Content-Type: application/json' \
  --data '{"anchor_url":"FULL_ANCHOR_URL_FOR_JUSTONESTUDIO","timeout":20}'
```

Response:

```json
{"solved":true,"token":"...","origin":"https://justonestudio.com:443","elapsed_ms":1234}
```

## Guardrails

- The v3 endpoint accepts only Google HTTPS anchor endpoints; the decoded `co`
  must be an HTTPS origin using port 443 or the default port.
- Browser endpoints validate page URLs with `validate_page_url`; this is not
  full SSRF protection against DNS resolution or redirects.
- Bearer API key is mandatory.
- Default rate limit: 60 requests/minute per caller.
- Error responses do not echo the anchor URL or upstream body.
- Use only on infrastructure you own or are explicitly authorized to test.

## reCAPTCHA v2 checkbox

`POST /v1/resolve/recaptcha-v2` accepts an HTTPS page URL containing a Google
reCAPTCHA v2 checkbox, not a reCAPTCHA v3 anchor URL. It uses PyPasser's browser
solver and audio challenge flow, not image selection. The `speech` extra is
installed alongside `vision`.

```bash
curl --show-error -X POST \
  'https://captcha-resolver.justonestudio.com/v1/resolve/recaptcha-v2' \
  -H "Authorization: Bearer ${RESOLVER_API_KEY}" \
  -H 'Content-Type: application/json' \
  --data '{"url":"https://your-authorized-site.example/form","timeout":30}'
```

The response has the same `solved`, `token`, `origin`, and `elapsed_ms` fields
as the other endpoints. Authentication and the shared rate limit apply.
`timeout` accepts 3-60 seconds: it limits navigation separately and is passed
to PyPasser as its per-step timeout, not a total request deadline.
For a checkbox inside a hidden form or popup, pass an optional `open_selector`
in the JSON body, for example `"open_selector":"#IMAGE5"`. After navigation,
the API clicks that selector once and waits for a visible checkbox iframe.
Exactly one visible widget must remain; its checkbox and response field are
scoped together so a hidden widget's token is not returned. Multiple visible
widgets or ambiguous response fields produce a 502 error. The opener should
only reveal the form, never submit it. Without this option, the existing
PyPasser page flow is unchanged.
The opened-form flow identifies challenge frames by their reCAPTCHA URL rather
than their localized title and bounds attribute probes to avoid an unlimited
Playwright wait. Google may still refuse the audio challenge for a browser or
network; this is surfaced as `Resolver failed: IpBlock`, not a solved token.
The audio flow may download its Vosk model on first use; allow outbound access
and a writable user cache. Local installations also need
`python -m playwright install --with-deps chromium`; Docker installs it during
the build. Only test on sites you own or are authorized to test.

The fork requires `vosk>=0.3.45` for `speech`. A compatible Linux x86_64 wheel
is available, but the current macOS environment cannot resolve that requirement.
Use the Linux Docker environment for the audio flow; mocked tests do not verify
speech dependencies or live CAPTCHA solving.

## Noncommercial Turnstile sitekey experiment

`POST /v1/resolve/turnstile-sitekey` is a separate, opt-in endpoint adapted from
[Theyka/Turnstile-Solver](https://github.com/Theyka/Turnstile-Solver). It uses
Patchright Chromium in headless mode and a reconstructed widget, not the
original page. The existing `/v1/resolve/turnstile` endpoint is unchanged.

This adaptation is **CC BY-NC 4.0**, for noncommercial experiments only.
See [third-party attribution and license](./THIRD_PARTY_NOTICES.txt). It is
disabled by default; export `ENABLE_TURNSTILE_SITEKEY_EXPERIMENT=1` in the
server environment to enable it. Copying `.env.example` alone does not load
environment variables into the service.

```bash
python -m patchright install --with-deps chromium
ENABLE_TURNSTILE_SITEKEY_EXPERIMENT=1 uvicorn app:app --host 127.0.0.1 --port 8000
```

Required fields: `url` (HTTPS, port 443) and `sitekey` (public widget key, not
the secret used for Siteverify). Optional fields: `action` (1-32 characters),
`cdata` (1-255 characters), and `timeout` (3-60 seconds, default 30).
Use the same action/cdata required by the widget being tested.

```bash
curl --show-error --max-time 90 \
  -X POST 'http://127.0.0.1:8000/v1/resolve/turnstile-sitekey' \
  -H "Authorization: Bearer ${RESOLVER_API_KEY}" \
  -H 'Content-Type: application/json' \
  --data '{"url":"https://your-authorized-site.example/form","sitekey":"1x00000000000000000000AA","timeout":30}'
```

The example uses Cloudflare's official dummy sitekey; its token is not valid
for production Siteverify. For real keys, receiving a nonempty token does not
prove the original website will accept it. The service does not submit forms
or validate tokens using a Siteverify secret.

The endpoint returns the existing `solved`, `token`, `origin`, `elapsed_ms`
shape and shares authentication/rate limits. An exhausted attempt loop returns
`solved: false` and `token: null`. Disabled experiments return 503, invalid
URLs return 400, invalid request fields return 422, processing deadline expiry
returns 504, and browser/upstream exceptions return sanitized 502 errors.
Unlike the older browser endpoints, `timeout` is a processing budget for the
entire solve operation; browser cleanup can add some time after cancellation.

## Cloudflare-only proxy

The following server environment variables apply only to
`/v1/resolve/turnstile` and `/v1/resolve/turnstile-sitekey`:

```dotenv
TURNSTILE_PROXY_SERVER=http://proxy-host.example:8080
TURNSTILE_PROXY_USERNAME=your-proxy-username
TURNSTILE_PROXY_PASSWORD=your-proxy-password
```

The server must be an `http://`, `https://`, or `socks5://` URL. Keep credentials
in the separate username/password variables, not in the URL. Both credentials
must be set together; unauthenticated proxies may leave both empty. Chromium
does not support authenticated SOCKS5 proxies.

For round-robin rotation, set `TURNSTILE_PROXY_POOL` to a JSON array on one
unquoted line in the private env file:

```dotenv
TURNSTILE_PROXY_POOL=[{"server":"http://proxy-a.example:8080","username":"user-a","password":"password-a"},{"server":"http://proxy-b.example:8080","username":"user-b","password":"password-b"}]
```

The two Cloudflare endpoints share one thread-safe rotation cursor per process.
Each request selects the next proxy; the same proxy remains in use throughout
that request. reCAPTCHA requests do not advance the cursor. The cursor wraps
after the last entry and resets when the pool configuration changes or the
process restarts. Use the Docker default of one Uvicorn worker for one shared
rotation; multiple workers each have their own cursor.

The pool takes precedence over the single-proxy variables above. Empty arrays,
invalid JSON, or invalid entries return sanitized 503 errors without falling
back to a single proxy or a direct connection. Keep only tested working proxies
in the pool. Runtime health checks and retries with a different proxy within
the same CAPTCHA solve are not performed. Once a proxy is selected, its rotation
slot is consumed even if that solve fails.

All browser page and Cloudflare resource requests for these two endpoints use
the configured proxy. `/v1/resolve` and `/v1/resolve/recaptcha-v2` remain unchanged
and do not use these variables. No configured proxy means direct connections,
as before. Invalid proxy configuration returns a sanitized 503; connection or
authentication failures never trigger a direct-connection fallback.

Use a private, Git-ignored file such as `.env.turnstile-proxy`, with mode `600`,
and pass it to Docker using `--env-file .env.turnstile-proxy`. Local Uvicorn may
load a suitable dotenv file explicitly with `--env-file`; files are not loaded
automatically. Do not commit proxy lists/credentials or print them in logs.
Proxy routing does not guarantee a real challenge will succeed or that the
target website will accept a returned token.

## Docker

The image includes Git to install the pinned PyPasser fork, `libatomic1` for
Playwright's bundled Node runtime, plus the Chromium versions and system
dependencies required by both Playwright and Patchright.
Browsers are installed in
`/ms-playwright`, shared with the non-root `appuser` running the API.

```bash
docker build -t captcha-resolver-vmt .
docker run --rm -p 8000:8000 captcha-resolver-vmt
```

For an explicitly noncommercial experiment, add
`-e ENABLE_TURNSTILE_SITEKEY_EXPERIMENT=1` when creating the container.

## Notes for Vercel

This API depends on Python/PyPasser and outbound network behavior, so a small container host (Railway, Render, Fly.io, Cloud Run, or a VPS) is preferable to Vercel Functions. The fixed API key is present in the source code, so anyone with access to it can authenticate.
