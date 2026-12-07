FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates libatomic1 \
    && rm -rf /var/lib/apt/lists/*
COPY pyproject.toml app.py sitekey_turnstile.py turnstile_proxy.py THIRD_PARTY_NOTICES.txt ./
RUN pip install --no-cache-dir . \
    && python -m playwright install --with-deps chromium \
    && python -m patchright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home appuser && chown -R appuser:appuser /app
USER appuser
EXPOSE 8000
CMD ["sh", "-c", "uvicorn app:app --host 0.0.0.0 --port ${PORT:-8000} --workers 1"]
