# syntax=docker/dockerfile:1.7
FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
COPY wheelhouse /tmp/nexus-wheelhouse
RUN --mount=type=cache,target=/root/.cache/pip \
    if [ -n "$(find /tmp/nexus-wheelhouse -name '*.whl' -print -quit)" ]; then \
      pip install --no-index --find-links=/tmp/nexus-wheelhouse -r requirements.txt; \
    else \
      PIP_RETRIES=10 PIP_TIMEOUT=120 PIP_DEFAULT_TIMEOUT=120 pip install --retries 10 --timeout 120 --default-timeout 120 -r requirements.txt; \
    fi
COPY app ./app
ENV PYTHONUNBUFFERED=1
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/api/v1/health')"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
