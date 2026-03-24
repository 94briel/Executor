from typing import Optional
from fastapi import APIRouter, HTTPException, Depends, Query
from executor_api.core.dependencies import verify_api_key, verify_elevated_api_key, get_wazuh_executor

from executor_api.services.wazuh_executor import WazuhExecutor, WazuhAPIError

router = APIRouter()

@router.get("/agents", tags=["Agents"])
async def list_agents(
    status: Optional[str] = Query(None, description="Filter by status: active, disconnected, pending"),
    group: Optional[str] = Query(None, description="Filter by group"),
    executor: WazuhExecutor = Depends(get_wazuh_executor),
    api_key: str = Depends(verify_api_key)
):
    """List Wazuh agents."""
    try:
        agents = await executor.get_agents(status=status, group=group)
        return {"agents": agents, "total": len(agents)}
    except WazuhAPIError as e:
        raise HTTPException(status_code=502, detail=f"Wazuh API error: {e.message}")

@router.post("/agents/{agent_id}/restart", tags=["Agents"])
async def restart_agent(
    agent_id: str,
    executor: WazuhExecutor = Depends(get_wazuh_executor),
    api_key: str = Depends(verify_elevated_api_key)
):
    """Restart a Wazuh agent."""
    try:
        result = await executor.restart_agent(agent_id)
        
        if result.success:
            return {
                "status": "success",
                "message": result.message,
                "agent_id": agent_id
            }
        else:
            raise HTTPException(status_code=502, detail=result.message)
            
    except WazuhAPIError as e:
        raise HTTPException(status_code=502, detail=f"Wazuh API error: {e.message}")
