FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements and install Python dependencies
COPY executor-service/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code and data
COPY executor-service/executor_api/ ./executor_api/
COPY data/ ./data/

# Create logs directory
RUN mkdir -p /app/logs

# Expose port
EXPOSE 8003

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD curl -f http://localhost:8003/health || exit 1

# Run the service
CMD ["python", "-m", "uvicorn", "executor_api.main:app", "--host", "0.0.0.0", "--port", "8003"]
