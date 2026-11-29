# captcha-resolver-vmt

Internal reCAPTCHA v3 test API, **hard-locked to `justonestudio.com` and its subdomains**. It validates the Google anchor URL and decoded `co` origin before invoking PyPasser. It does not submit tokens to a website.

## Local setup

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
cp .env.example .env
export RESOLVER_API_KEY="$(openssl rand -hex 32)"
uvicorn app:app --host 127.0.0.1 --port 8000
```

## Request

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
- The decoded `co` must be `justonestudio.com` or a real subdomain, HTTPS/443.
- Bearer API key is mandatory.
- Default rate limit: 10 requests/minute per caller.
- Error responses do not echo the anchor URL or upstream body.
- Use only on infrastructure you own or are explicitly authorized to test.

## Docker

```bash
docker build -t captcha-resolver-vmt .
docker run --rm -p 8000:8000 \
  -e RESOLVER_API_KEY='replace-me' \
  captcha-resolver-vmt
```

## Notes for Vercel

This API depends on Python/PyPasser and outbound network behavior, so a small container host (Railway, Render, Fly.io, Cloud Run, or a VPS) is preferable to Vercel Functions. Keep `RESOLVER_API_KEY` server-side.
