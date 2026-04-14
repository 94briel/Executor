from datetime import datetime
from fastapi import APIRouter, Depends
from agent_manager_api.core.dependencies import get_wazuh_config_manager
from agent_manager_api.services.wazuh_config_manager import WazuhConfigManager

router = APIRouter()


@router.get("/health", tags=["Health"])
async def health_check():
    """Basic health check."""
    return {
        "status": "healthy",
        "service": "agent-manager",
        "timestamp": datetime.utcnow().isoformat() + "Z"
    }


@router.get("/ready", tags=["Health"])
async def readiness_check(
    manager: WazuhConfigManager = Depends(get_wazuh_config_manager)
):
    """Readiness check -- verifies Wazuh Manager connectivity."""
    wazuh_health = await manager.health_check()

    wazuh_ok = wazuh_health.get("wazuh_manager", {}).get("status") == "connected"

    return {
        "status": "ready" if wazuh_ok else "degraded",
        "checks": {
            "wazuh_manager": wazuh_health.get("wazuh_manager", {})
        },
        "timestamp": datetime.utcnow().isoformat() + "Z"
    }


@router.get("/wazuh/health", tags=["Health"])
async def wazuh_health(
    manager: WazuhConfigManager = Depends(get_wazuh_config_manager)
):
    """Check Wazuh Manager connectivity and info."""
    try:
        health = await manager.health_check()
        return health
    except Exception as e:
        return {"status": "error", "message": str(e)}
