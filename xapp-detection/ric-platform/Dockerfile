FROM --platform=linux/arm64 python:3.11-slim

# Install runtime dependencies first (layer-cached unless they change)
RUN pip install --no-cache-dir fastapi "uvicorn[standard]" pydantic

# Copy application source into a fixed working directory
WORKDIR /app/ric-platform
COPY ric-platform/main.py ric-platform/models.py ./

EXPOSE 8001

ENV LOG_LEVEL=info

HEALTHCHECK --interval=10s --timeout=5s --start-period=15s --retries=5 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8001/health')"

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8001"]
