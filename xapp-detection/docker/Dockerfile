# Multi-stage ARM64-compatible Dockerfile for the xApp Detection System
# Compatible with Mac M1/M2 (Apple Silicon) and standard x86_64
FROM --platform=linux/arm64 python:3.11-slim AS base

LABEL maintainer="hienntt.kma@gmail.com"
LABEL description="Context-Aware Behavioral Detection of Malicious xApps in Near-RT RIC"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    g++ \
    libgomp1 \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy source
COPY . .

# Create data directories
RUN mkdir -p /app/data/profiles /app/data/traces /app/data/benchmarks /app/results

# ─── RIC Platform Service ───────────────────────────────────────────────────
FROM base AS ric-platform
EXPOSE 8765
CMD ["python", "-m", "core.ric", "--serve"]

# ─── Detection Engine Service ───────────────────────────────────────────────
FROM base AS detection-engine
CMD ["python", "-m", "detection.detector", "--daemon"]

# ─── Dashboard Service ───────────────────────────────────────────────────────
FROM base AS dashboard
EXPOSE 8080
CMD ["python", "dashboard/app.py", "--host", "0.0.0.0", "--port", "8080"]

# ─── Default: Full System (for development) ──────────────────────────────────
FROM base AS full
EXPOSE 8080 8765 9090
CMD ["python", "scripts/run_experiment.py", "--mode", "quick"]
