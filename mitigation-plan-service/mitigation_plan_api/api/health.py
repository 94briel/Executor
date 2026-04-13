from datetime import datetime
from fastapi import APIRouter

from mitigation_plan_api.core.dependencies import get_planner
from mitigation_plan_api.core.storage import mitigation_plans

router = APIRouter()


@router.get("/health", tags=["Health"])
async def health_check():
    try:
        planner = get_planner()
        stats = planner.get_ontology_stats()
        ontology_loaded = True
    except RuntimeError:
        stats = {}
        ontology_loaded = False

    return {
        "status": "healthy",
        "service": "mitigation-plan-service",
        "version": "1.0",
        "reasoning_engine": "Deterministic (severity-based)",
        "ontology_loaded": ontology_loaded,
        "defense_count": stats.get("defense_count", 0),
        "attack_count": stats.get("attack_count", 0),
        "mapping_count": stats.get("mapping_count", 0),
        "plan_count": len(mitigation_plans),
        "timestamp": datetime.utcnow().isoformat() + "Z",
    }
