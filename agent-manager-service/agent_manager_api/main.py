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

from agent_manager_api.api.health import router as health_router
from agent_manager_api.api.agents import router as agents_router
from agent_manager_api.api.commands import router as commands_router
from agent_manager_api.api.active_responses import router as active_responses_router
from agent_manager_api.api.tiers import router as tiers_router
from agent_manager_api.api.sync import router as sync_router

from agent_manager_api.core.config import TIER_DEFAULTS_CONFIG, WAZUH_COMMANDS_CONFIG
from agent_manager_api.core.dependencies import wazuh_config, set_wazuh_config_manager

from agent_manager_api.services.wazuh_config_manager import (
    WazuhConfigManager, agent_inventory, tier_manager, capability_catalog
)

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

config_manager_instance = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global config_manager_instance
    logger.info("Starting Agent Manager Service...")

    config_manager_instance = WazuhConfigManager(config=wazuh_config)
    set_wazuh_config_manager(config_manager_instance)

    # Load tier defaults
    try:
        tier_manager.load_defaults(TIER_DEFAULTS_CONFIG)
        logger.info("Tier defaults loaded successfully")
    except Exception as e:
        logger.warning(f"Could not load tier defaults: {e}")

    # Load capability catalog from wazuh_commands.json
    capability_catalog.load_from_commands_config(WAZUH_COMMANDS_CONFIG)
    logger.info("Capability catalog loaded successfully")

    # Seed agent inventory from agent_mappings.json if it exists
    agent_mappings_path = os.getenv("AGENT_MAPPINGS_CONFIG", "/app/data/agent_mappings.json")
    agent_inventory.seed_from_file(agent_mappings_path)

    # Verify Wazuh Manager connectivity and sync agents
    try:
        health = await config_manager_instance.health_check()
        if health.get("wazuh_manager", {}).get("status") == "connected":
            logger.info("Successfully connected to Wazuh Manager")
            await config_manager_instance.sync_agents_from_wazuh()
            agent_inventory.save_to_file(agent_mappings_path)
        else:
            logger.warning(f"Wazuh Manager connection status: {health}")
    except Exception as e:
        logger.warning(f"Could not verify Wazuh connection: {e}")

    yield

    logger.info("Shutting down Agent Manager Service...")
    if config_manager_instance:
        await config_manager_instance.close()


app = FastAPI(
    title="Agent Manager Service",
    description="Manages Wazuh agent capabilities, AR command registration, and server-side configuration.",
    version="1.0",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None
)


@app.get("/docs", include_in_schema=False)
async def custom_swagger_ui_html():
    return get_swagger_ui_html(
        openapi_url="/openapi/agent-manager.json",
        title="Agent Manager API - Swagger UI",
        swagger_ui_parameters={
            "urls": [
                {"name": "Agent Manager API", "url": "/openapi/agent-manager.json"}
            ]
        }
    )


@app.get("/openapi/agent-manager.json", include_in_schema=False)
async def get_openapi_json():
    spec_path = BASE_DIR / "docs" / "agent-manager-api.yaml"
    if not spec_path.exists():
        return JSONResponse({"error": "OpenAPI spec not found"}, status_code=404)
    with open(spec_path, "r") as f:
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
app.include_router(agents_router, prefix="/api/v1")
app.include_router(commands_router, prefix="/api/v1")
app.include_router(active_responses_router, prefix="/api/v1")
app.include_router(tiers_router, prefix="/api/v1")
app.include_router(sync_router, prefix="/api/v1")

if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("SERVICE_PORT", "8004"))
    uvicorn.run("agent_manager_api.main:app", host="0.0.0.0", port=port, reload=True)
