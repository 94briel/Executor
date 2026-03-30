FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements and install Python dependencies
COPY agent-manager-service/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code and data
COPY agent-manager-service/agent_manager_api/ ./agent_manager_api/
COPY data/ ./data/

# Create logs directory
RUN mkdir -p /app/logs

# Expose port
EXPOSE 8004

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD curl -f http://localhost:8004/health || exit 1

# Run the service
CMD ["python", "-m", "uvicorn", "agent_manager_api.main:app", "--host", "0.0.0.0", "--port", "8004"]
