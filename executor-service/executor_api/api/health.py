from datetime import datetime
from fastapi import APIRouter, Depends
from executor_api.core.dependencies import get_wazuh_executor, PlaybookServiceClient, DEFAULT_API_KEY
from executor_api.core.config import PLAYBOOK_SERVICE_URL

from executor_api.services.wazuh_executor import WazuhExecutor

router = APIRouter()

@router.get("/health", tags=["Health"])
async def health_check():
    """Basic health check."""
    return {
        "status": "healthy",
        "service": "executor",
        "timestamp": datetime.utcnow().isoformat() + "Z"
    }

@router.get("/ready", tags=["Health"])
async def readiness_check(executor: WazuhExecutor = Depends(get_wazuh_executor)):
    """Comprehensive readiness check."""
    wazuh_health = await executor.health_check()
    
    playbook_client = PlaybookServiceClient(PLAYBOOK_SERVICE_URL, DEFAULT_API_KEY)
    playbook_ok = await playbook_client.health_check()
    
    all_ok = (
        wazuh_health.get("wazuh_manager", {}).get("status") == "connected" and
        playbook_ok
    )
    
    return {
        "status": "ready" if all_ok else "degraded",
        "checks": {
            "wazuh_manager": wazuh_health.get("wazuh_manager", {}),
            "playbook_service": {"status": "connected" if playbook_ok else "disconnected"}
        },
        "timestamp": datetime.utcnow().isoformat() + "Z"
    }

@router.get("/wazuh/health", tags=["Health"])
async def wazuh_health(executor: WazuhExecutor = Depends(get_wazuh_executor)):
    """Check Wazuh Manager connectivity."""
    try:
        health = await executor.health_check()
        return health
    except Exception as e:
        return {"status": "error", "message": str(e)}
