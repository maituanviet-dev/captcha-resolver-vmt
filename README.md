# captcha-resolver-vmt

Internal CAPTCHA test API for reCAPTCHA v3, reCAPTCHA v2, and Turnstile.
The v3 endpoint validates the Google anchor URL and decoded `co` origin before
invoking PyPasser. The service does not submit returned tokens to a website.

## Local setup

PyPasser is installed from the [maituanviet-dev fork](https://github.com/maituanviet-dev/PyPasser),
pinned to commit `839fa95f1e6a62ec97706d7c675ebaf16525f7c7` in `pyproject.toml`.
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

## Docker

The image includes Git to install the pinned PyPasser fork, `libatomic1` for
Playwright's bundled Node runtime, plus Chromium and its system dependencies.
Browsers are installed in
`/ms-playwright`, shared with the non-root `appuser` running the API.

```bash
docker build -t captcha-resolver-vmt .
docker run --rm -p 8000:8000 captcha-resolver-vmt
```

## Notes for Vercel

This API depends on Python/PyPasser and outbound network behavior, so a small container host (Railway, Render, Fly.io, Cloud Run, or a VPS) is preferable to Vercel Functions. The fixed API key is present in the source code, so anyone with access to it can authenticate.
