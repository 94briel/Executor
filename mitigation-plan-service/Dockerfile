FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

COPY mitigation-plan-service/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY mitigation-plan-service/mitigation_plan_api/ ./mitigation_plan_api/
COPY data/ ./data/

EXPOSE 8001

HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD curl -f http://localhost:8001/health || exit 1

CMD ["python", "-m", "uvicorn", "mitigation_plan_api.main:app", "--host", "0.0.0.0", "--port", "8001"]
