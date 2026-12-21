# Self-hosted ScopeGuard gateway: one process, one SQLite file on a volume.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    SCOPEGUARD_DB_URL=sqlite:////data/scopeguard.db
WORKDIR /app
COPY pyproject.toml ./
COPY scopeguard ./scopeguard
RUN pip install --no-cache-dir ".[drafter]" && useradd -r -u 10001 sg && mkdir /data && chown sg /data
USER sg
VOLUME /data
EXPOSE 8080
HEALTHCHECK CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/health')"
CMD ["python", "-m", "scopeguard", "serve", "--host", "0.0.0.0", "--port", "8080"]
