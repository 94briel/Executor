from datetime import datetime
from fastapi import APIRouter
from playbook_api.core.storage import playbooks

router = APIRouter()

@router.get("/health", tags=["Health"])
async def health_check():
    return {
        "status": "healthy",
        "service": "playbook-service",
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "playbook_count": len(playbooks)
    }
