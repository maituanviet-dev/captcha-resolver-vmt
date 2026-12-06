# captcha-resolver-vmt

Internal reCAPTCHA v3 test API. It validates the Google anchor URL and decoded `co` origin before invoking PyPasser. It does not submit tokens to a website.

## Local setup

PyPasser is installed from the [maituanviet-dev fork](https://github.com/maituanviet-dev/PyPasser),
pinned to commit `910c3def3d69e68d42d86ccba5a1b4cf105ee1ed` in `pyproject.toml`.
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

- Only Google HTTPS anchor endpoints are accepted.
- The decoded `co` must be an HTTPS origin using port 443 or the default port.
- Bearer API key is mandatory.
- Default rate limit: 60 requests/minute per caller.
- Error responses do not echo the anchor URL or upstream body.
- Use only on infrastructure you own or are explicitly authorized to test.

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
