FROM python:3.12-slim-bookworm AS web
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
WORKDIR /app
COPY pyproject.toml README.md manage.py ./
COPY scanner scanner
COPY portal portal
RUN pip install --no-cache-dir '.[portal]' && useradd --create-home --uid 10001 lexbench
USER lexbench
EXPOSE 8000
CMD ["gunicorn", "portal.wsgi:application", "--bind", "0.0.0.0:8000", "--workers", "2", "--timeout", "30"]

FROM web AS worker
USER root
RUN python -m playwright install --with-deps chromium && chmod -R a+rX /ms-playwright
USER lexbench
CMD ["python", "manage.py", "audit_worker"]
