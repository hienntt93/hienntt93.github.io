## O-RAN xApp Detection Engine — ARM64 Container Image
##
## Build:
##   docker build --platform linux/arm64 -t xapp-detection-engine:latest \
##          -f detection-engine/Dockerfile .
##
## Run (standalone):
##   docker run --platform linux/arm64 -p 8003:8003 xapp-detection-engine:latest
##
## Environment variables (all optional):
##   HOST        — bind address (default: 0.0.0.0)
##   PORT        — listen port  (default: 8003)
##   LOG_LEVEL   — uvicorn log level: debug|info|warning|error (default: info)
##   RELOAD      — set to "true" to enable hot-reload (development only)

FROM --platform=linux/arm64 python:3.11-slim

# ── OS dependencies ────────────────────────────────────────────────────────
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        gcc \
        g++ \
        libopenblas-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# ── Python dependencies ────────────────────────────────────────────────────
# Install before copying source so the layer is cached unless requirements change
RUN pip install --no-cache-dir \
        fastapi \
        "uvicorn[standard]" \
        numpy \
        scikit-learn \
        pydantic \
        pyyaml \
        httpx

# ── Source files ───────────────────────────────────────────────────────────
# Copy the detection engine module
COPY detection-engine/ ./detection-engine/

# Copy shared parent modules that the detection engine imports
COPY detection/    ./detection/
COPY profiling/    ./profiling/
COPY telemetry/    ./telemetry/
COPY config/       ./config/

# Create __init__.py in detection-engine so Python treats it as a package
RUN touch ./detection-engine/__init__.py

# ── Runtime ────────────────────────────────────────────────────────────────
EXPOSE 8003

ENV HOST=0.0.0.0
ENV PORT=8003
ENV LOG_LEVEL=info
ENV RELOAD=false
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1

# Healthcheck (requires the service to be responding before Docker marks it healthy)
HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8003/health')"

WORKDIR /app/detection-engine

CMD ["sh", "-c", \
     "uvicorn main:app \
        --host ${HOST} \
        --port ${PORT} \
        --log-level ${LOG_LEVEL}"]
