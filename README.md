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
