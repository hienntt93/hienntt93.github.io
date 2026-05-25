# E2 Node Simulator — ARM64-compatible Docker image
# Exposes the FastAPI service on port 8002.

# Use the official Python slim image. The linux/arm64 platform is specified
# so this works on Apple Silicon, Raspberry Pi 4/5, and AWS Graviton hosts.
FROM --platform=linux/arm64 python:3.11-slim

# Metadata
LABEL maintainer="hienntt93" \
      description="O-RAN E2 Node Simulator" \
      version="1.0.0"

# Avoid interactive prompts from apt
ENV DEBIAN_FRONTEND=noninteractive

# Install system-level build tools needed by numpy
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        gcc \
        g++ \
        libopenblas-dev \
    && rm -rf /var/lib/apt/lists/*

# Working directory inside the container
WORKDIR /app

# Copy dependency list first to leverage Docker layer caching
COPY requirements.txt ./

# Install Python dependencies
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copy application source
COPY main.py metrics_generator.py ./

# Expose the simulator port
EXPOSE 8002

# Healthcheck: poll the /health endpoint every 30 s
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8002/health')"

# Run the FastAPI app with uvicorn
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8002", "--log-level", "info"]
