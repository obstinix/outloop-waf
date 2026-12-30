FROM python:3.11-slim AS base

WORKDIR /app

# Install deps first (cached layer)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY api/ ./api/

EXPOSE 8000

# Give an open event stream one second, or a reload would wait for it for ever
CMD ["uvicorn", "api.index:app", "--host", "0.0.0.0", "--port", "8000", "--reload", "--timeout-graceful-shutdown", "1"]
