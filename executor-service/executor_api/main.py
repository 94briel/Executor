import os
import logging
import yaml
from pathlib import Path
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.middleware.cors import CORSMiddleware

BASE_DIR = Path(__file__).resolve().parent

from executor_api.api.executions import router as executions_router
from executor_api.api.agents import router as agents_router
from executor_api.api.commands import router as commands_router
from executor_api.api.health import router as health_router

from executor_api.core.config import WAZUH_COMMANDS_CONFIG, AGENT_MAPPINGS_CONFIG, AGENT_MANAGER_URL, DEFAULT_API_KEY
from executor_api.core.dependencies import wazuh_config, set_wazuh_executor

from executor_api.services.wazuh_executor import WazuhExecutor, command_mappings, agent_mappings

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

wazuh_executor_instance = None

@asynccontextmanager
async def lifespan(app: FastAPI):
    global wazuh_executor_instance
    logger.info("Starting Executor Service...")
    
    wazuh_executor_instance = WazuhExecutor(config=wazuh_config)
    set_wazuh_executor(wazuh_executor_instance)
    
    try:
        command_mappings.load_mappings(WAZUH_COMMANDS_CONFIG)
        logger.info("Command mappings loaded successfully")
    except FileNotFoundError as e:
        raise RuntimeError(f"Command mappings file not found: {e}.") from e

    # Try loading agent mappings from Agent Manager Service first, fall back to file
    if AGENT_MANAGER_URL:
        loaded = await agent_mappings.load_from_service(AGENT_MANAGER_URL, DEFAULT_API_KEY)
        if not loaded:
            agent_mappings.load(AGENT_MAPPINGS_CONFIG)
    else:
        agent_mappings.load(AGENT_MAPPINGS_CONFIG)
    logger.info("Agent mappings loaded successfully")
    
    try:
        health = await wazuh_executor_instance.health_check()
        if health.get("wazuh_manager", {}).get("status") == "connected":
            logger.info("Successfully connected to Wazuh Manager")
        else:
            logger.warning(f"Wazuh Manager connection status: {health}")
    except Exception as e:
        logger.warning(f"Could not verify Wazuh connection: {e}")
    
    yield
    
    logger.info("Shutting down Executor Service...")
    if wazuh_executor_instance:
        await wazuh_executor_instance.close()

app = FastAPI(
    title="Executor Service",
    description="Executes CACAO playbooks via Wazuh Active Response.",
    version="1.0",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None
)

@app.get("/docs", include_in_schema=False)
async def custom_swagger_ui_html():
    return get_swagger_ui_html(
        openapi_url="/openapi/executor.json",
        title="SOAR API Gateway - Swagger UI",
        swagger_ui_parameters={
            "urls": [
                {"name": "Playbook Service API", "url": "/openapi/playbook.json"},
                {"name": "Executor Service API", "url": "/openapi/executor.json"}
            ]
        }
    )

@app.get("/openapi/executor.json", include_in_schema=False)
async def get_openapi_json():
    with open(BASE_DIR / "docs" / "executor-api.yaml", "r") as f:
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
# Notice we added the /api/v1 inside wazuh_health in health.py or we can prefix here.
app.include_router(executions_router, prefix="/api/v1")
app.include_router(agents_router, prefix="/api/v1")
app.include_router(commands_router, prefix="/api/v1")

if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("SERVICE_PORT", "8003"))
    uvicorn.run("executor_api.main:app", host="0.0.0.0", port=port, reload=True)
