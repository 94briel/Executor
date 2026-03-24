import os
import logging
import yaml
from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.middleware.cors import CORSMiddleware

BASE_DIR = Path(__file__).resolve().parent

from playbook_api.api.playbooks import router as playbooks_router
from playbook_api.api.health import router as health_router

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="Playbook Service",
    description="CACAO Security Playbook Management",
    version="1.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None
)

@app.get("/docs", include_in_schema=False)
async def custom_swagger_ui_html():
    return get_swagger_ui_html(
        openapi_url="/openapi/playbook.json",
        title="SOAR API Gateway - Swagger UI",
        swagger_ui_parameters={
            "layout": "StandaloneLayout",
            "urls": [
                {"name": "Playbook Service API", "url": "/openapi/playbook.json"},
                {"name": "Executor Service API", "url": "/openapi/executor.json"}
            ]
        }
    )

@app.get("/openapi/playbook.json", include_in_schema=False)
async def get_openapi_json():
    with open(BASE_DIR / "docs" / "playbook-api.yaml", "r") as f:
        spec = yaml.safe_load(f)
    return JSONResponse(spec)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(health_router)
app.include_router(playbooks_router, prefix="/api/v1")

if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("SERVICE_PORT", "8002"))
    uvicorn.run("playbook_api.main:app", host="0.0.0.0", port=port, reload=True)
