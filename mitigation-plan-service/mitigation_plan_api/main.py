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

from mitigation_plan_api.api.health import router as health_router
from mitigation_plan_api.api.ontology import router as ontology_router
from mitigation_plan_api.api.planning import router as planning_router

from mitigation_plan_api.core.config import D3FEND_OWL_PATH
from mitigation_plan_api.core.dependencies import set_planner

from mitigation_plan_api.services.ontology_manager import D3FENDOntologyManager
from mitigation_plan_api.services.defense_selector import DeterministicDefenseSelector
from mitigation_plan_api.services.planner import D3FENDPlanner

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Starting Mitigation Plan Service...")

    ontology = D3FENDOntologyManager()
    ontology.load(D3FEND_OWL_PATH)
    stats = ontology.get_statistics()
    logger.info(
        f"D3FEND ontology loaded: {stats['defense_count']} defenses, "
        f"{stats['attack_count']} attacks, {stats['mapping_count']} mappings"
    )

    engine = DeterministicDefenseSelector(ontology_manager=ontology)
    planner = D3FENDPlanner(ontology_manager=ontology, engine=engine)
    set_planner(planner)

    logger.info("Reasoning: Deterministic defense selector (severity-based)")
    logger.info("Mitigation Plan Service ready")

    yield

    logger.info("Shutting down Mitigation Plan Service...")


app = FastAPI(
    title="Mitigation Plan Service",
    description="D3FEND ontology-driven defense selection and CACAO playbook generation",
    version="1.0",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


@app.get("/docs", include_in_schema=False)
async def custom_swagger_ui_html():
    return get_swagger_ui_html(
        openapi_url="/openapi/mitigation-plan.json",
        title="Mitigation Plan API - Swagger UI",
        swagger_ui_parameters={
            "urls": [
                {"name": "Mitigation Plan API", "url": "/openapi/mitigation-plan.json"},
            ]
        },
    )


@app.get("/openapi/mitigation-plan.json", include_in_schema=False)
async def get_openapi_json():
    spec_path = BASE_DIR / "docs" / "mitigation-plan-api.yaml"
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
app.include_router(ontology_router, prefix="/api/v1")
app.include_router(planning_router, prefix="/api/v1")

if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("SERVICE_PORT", "8001"))
    uvicorn.run("mitigation_plan_api.main:app", host="0.0.0.0", port=port, reload=True)
