# ARES — container image.
# No secrets in the image: the HMAC key is supplied at runtime only.
#   docker run -e ARES_HMAC_KEY=<key> -p 127.0.0.1:8080:8080 ares
# The Web Console binds to 127.0.0.1 inside the container; publish it
# on localhost only (see docker-compose.yml).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ARES_DB=/app/data/ares.db

WORKDIR /app
COPY . /app

RUN useradd -m ares && mkdir -p /app/data && chown -R ares:ares /app
USER ares

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/status', timeout=3)"

CMD ["python", "-m", "ares", "web", "--host", "127.0.0.1", "--port", "8080"]
