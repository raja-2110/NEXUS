FROM node:24-slim AS web
WORKDIR /src/apps/dashboard
COPY apps/dashboard/package*.json ./
RUN --mount=type=secret,id=buildca if [ -f /run/secrets/buildca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/buildca; fi; npm ci --no-audit
COPY apps/dashboard/ ./
COPY apps/shared/ ../shared/
RUN npm run build

FROM python:3.12-slim
WORKDIR /srv
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
COPY requirements*.txt ./
RUN --mount=type=secret,id=buildca if [ -f /run/secrets/buildca ]; then export PIP_CERT=/run/secrets/buildca; fi; pip install --no-cache-dir -r requirements-server.txt && pip check
COPY --chown=10001:10001 apps/api/ apps/api/
COPY --chown=10001:10001 scripts/local_backup.py scripts/local_backup.py
COPY --chown=10001:10001 ml/results.json ml/results.json
COPY --chown=10001:10001 --from=web /src/apps/dashboard/dist/ apps/dashboard/dist/
USER 10001:10001
CMD ["python","-m","uvicorn","apps.api.main:app","--host","0.0.0.0","--port","8765","--no-access-log","--no-proxy-headers"]
