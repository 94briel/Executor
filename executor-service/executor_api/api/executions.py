import uuid
import logging
import httpx
from datetime import datetime
from typing import Optional
from fastapi import APIRouter, HTTPException, BackgroundTasks, Depends, Query

from executor_api.schemas.executor_dto import ExecutionRequest, DirectExecutionRequest, ExecutionResponse, ExecutionStatus
from executor_api.core.storage import executions
from executor_api.core.dependencies import verify_api_key, verify_elevated_api_key, get_wazuh_executor
from executor_api.core.config import PLAYBOOK_SERVICE_URL, DEFAULT_API_KEY

from executor_api.services.wazuh_executor import WazuhExecutor, WazuhAPIError, WazuhAgentNotFoundError

logger = logging.getLogger(__name__)

router = APIRouter()

async def execute_playbook_async(execution_id: str, executor: WazuhExecutor):
    """Background task to execute a playbook."""
    ex = executions.get(execution_id)
    if not ex:
        return
    
    try:
        logger.info(f"Starting REAL execution {execution_id}")
        
        ex["status"] = ExecutionStatus.RUNNING.value
        ex["start_time"] = datetime.utcnow().isoformat() + "Z"
        
        playbook = ex["playbook"]
        agent_names = ex["affected_agents"]

        agent_ids = await executor.resolve_agent_names_to_ids(agent_names)

        results = await executor.execute_playbook(
            playbook=playbook,
            agents=agent_ids,
            dry_run=False,
            context=ex.get("context", {}),
        )
        
        ex["steps_completed"] = results.get("steps_completed", 0)
        ex["results"] = {
            "steps_executed": results.get("steps_executed", {}),
            "failed_step": results.get("failed_step"),
            "duration_ms": results.get("duration_ms")
        }
        
        if results.get("overall_status") == "success":
            ex["status"] = ExecutionStatus.SUCCESS.value
        else:
            ex["status"] = ExecutionStatus.FAILED.value
        
        ex["end_time"] = datetime.utcnow().isoformat() + "Z"
        logger.info(f"Execution {execution_id} completed: {ex['status']}")

    except WazuhAgentNotFoundError as e:
        logger.error(f"Execution {execution_id} failed — agent lookup error: {e}")
        ex["status"] = ExecutionStatus.FAILED.value
        ex["end_time"] = datetime.utcnow().isoformat() + "Z"
        ex["results"] = {"error": str(e)}
    except Exception as e:
        logger.error(f"Execution {execution_id} failed: {e}")
        ex["status"] = ExecutionStatus.FAILED.value
        ex["end_time"] = datetime.utcnow().isoformat() + "Z"
        ex["results"] = {"error": str(e)}

@router.post("/executions", response_model=ExecutionResponse, tags=["Executions"])
async def create_execution(
    request: ExecutionRequest,
    background_tasks: BackgroundTasks,
    executor: WazuhExecutor = Depends(get_wazuh_executor),
    api_key: str = Depends(verify_api_key)
):
    """Execute a CACAO playbook by ID or by supplying the full object."""
    if request.playbook:
        playbook = request.playbook
    elif request.playbook_id:
        url = f"{PLAYBOOK_SERVICE_URL}/api/v1/playbooks/{request.playbook_id}"
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.get(url, headers={"X-API-Key": DEFAULT_API_KEY})
        except httpx.RequestError as e:
            raise HTTPException(status_code=502, detail=f"Could not reach Playbook Service at {PLAYBOOK_SERVICE_URL}: {e}")
        if resp.status_code == 404:
            raise HTTPException(status_code=404, detail=f"Playbook {request.playbook_id} not found in Playbook Service")
        if resp.status_code != 200:
            raise HTTPException(status_code=502, detail=f"Playbook Service returned {resp.status_code}")
        playbook = resp.json()
    else:
        raise HTTPException(status_code=422, detail="Provide either 'playbook_id' or 'playbook'")

    playbook_id = playbook.get("id", "unknown")

    execution_id = f"exec--{uuid.uuid4()}"

    execution = {
        "execution_id": execution_id,
        "playbook_id": playbook_id,
        "playbook_name": playbook.get("name", "Unknown"),
        "playbook": playbook,
        "affected_agents": request.affected_agents,
        "context": request.context,
        "dry_run": False,
        "status": ExecutionStatus.QUEUED.value,
        "created_at": datetime.utcnow().isoformat() + "Z",
        "start_time": None,
        "end_time": None,
        "steps_completed": 0,
        "steps_total": len(playbook.get("workflow", {})),
        "results": {}
    }

    executions[execution_id] = execution

    background_tasks.add_task(execute_playbook_async, execution_id, executor)
    logger.info(f"Created execution {execution_id} for playbook {playbook_id}")

    return ExecutionResponse(
        execution_id=execution_id,
        status="queued",
        message="Execution queued",
        playbook_id=playbook_id,
        playbook_name=playbook.get("name"),
        created_at=execution["created_at"]
    )

@router.post("/executions/direct", tags=["Executions"])
async def direct_execution(
    request: DirectExecutionRequest,
    executor: WazuhExecutor = Depends(get_wazuh_executor),
    api_key: str = Depends(verify_api_key)
):
    try:
        agent_ids = await executor.resolve_agent_names_to_ids(request.agents)
        result = await executor.execute_active_response(
            command=request.command,
            agent_list=agent_ids,
            arguments=request.arguments,
            alert=request.alert_data or {},
            custom=request.custom
        )
        
        execution_id = f"direct--{uuid.uuid4()}"
        
        executions[execution_id] = {
            "execution_id": execution_id,
            "type": "direct",
            "command": request.command,
            "agents": request.agents,
            "dry_run": False,
            "status": "success" if result.success else "failed",
            "result": {
                "success": result.success,
                "message": result.message,
                "affected_agents": result.affected_agents
            },
            "created_at": datetime.utcnow().isoformat() + "Z"
        }

        return {
            "execution_id": execution_id,
            "status": "success" if result.success else "failed",
            "dry_run": False,
            "success": result.success,
            "message": result.message,
            "affected_agents": result.affected_agents
        }
        
    except WazuhAgentNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e.message))
    except WazuhAPIError as e:
        raise HTTPException(status_code=502, detail=f"Wazuh API error: {e.message}")
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.get("/executions/{execution_id}", tags=["Executions"])
async def get_execution_status(
    execution_id: str,
    api_key: str = Depends(verify_api_key)
):
    if execution_id not in executions:
        raise HTTPException(status_code=404, detail="Execution not found")
    
    ex = executions[execution_id]
    
    duration = None
    if ex.get("start_time") and ex.get("end_time"):
        start = datetime.fromisoformat(ex["start_time"].replace("Z", ""))
        end = datetime.fromisoformat(ex["end_time"].replace("Z", ""))
        duration = (end - start).total_seconds()
    
    return {
        "execution_id": ex["execution_id"],
        "status": ex["status"],
        "playbook_id": ex.get("playbook_id", "N/A"),
        "playbook_name": ex.get("playbook_name", "Direct Execution"),
        "dry_run": False,
        "start_time": ex.get("start_time"),
        "end_time": ex.get("end_time"),
        "duration_seconds": duration,
        "steps_completed": ex.get("steps_completed", 0),
        "steps_total": ex.get("steps_total", 0),
        "affected_agents": ex.get("affected_agents", ex.get("agents", [])),
        "results": ex.get("results", ex.get("result", {}))
    }

@router.get("/executions", tags=["Executions"])
async def list_executions(
    status: Optional[str] = Query(None),
    playbook_id: Optional[str] = Query(None),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    api_key: str = Depends(verify_api_key)
):
    filtered = list(executions.values())
    
    if status:
        filtered = [e for e in filtered if e["status"] == status]
    if playbook_id:
        filtered = [e for e in filtered if e.get("playbook_id") == playbook_id]
    
    filtered = sorted(filtered, key=lambda x: x["created_at"], reverse=True)
    
    total = len(filtered)
    filtered = filtered[offset:offset + limit]
    
    return {
        "total": total,
        "offset": offset,
        "limit": limit,
        "executions": [
            {
                "execution_id": e["execution_id"],
                "playbook_name": e.get("playbook_name", "Direct"),
                "status": e["status"],
                "dry_run": False,
                "created_at": e["created_at"]
            }
            for e in filtered
        ]
    }

@router.post("/executions/{execution_id}/approve", tags=["Executions"])
async def approve_execution(
    execution_id: str,
    background_tasks: BackgroundTasks,
    executor: WazuhExecutor = Depends(get_wazuh_executor),
    api_key: str = Depends(verify_elevated_api_key)
):
    if execution_id not in executions:
        raise HTTPException(status_code=404, detail="Execution not found")
    
    ex = executions[execution_id]
    
    if ex["status"] != ExecutionStatus.BLOCKED.value:
        raise HTTPException(status_code=400, detail=f"Execution is not blocked (status: {ex['status']})")
    
    ex["approved"] = True
    ex["status"] = ExecutionStatus.QUEUED.value
    ex["approved_at"] = datetime.utcnow().isoformat() + "Z"

    background_tasks.add_task(execute_playbook_async, execution_id, executor)
    logger.info(f"Approved execution {execution_id}")
    
    return {"message": "Execution approved and queued", "execution_id": execution_id}

@router.post("/executions/{execution_id}/cancel", tags=["Executions"])
async def cancel_execution(execution_id: str, api_key: str = Depends(verify_api_key)):
    if execution_id not in executions:
        raise HTTPException(status_code=404, detail="Execution not found")
    
    ex = executions[execution_id]
    
    if ex["status"] in [ExecutionStatus.SUCCESS.value, ExecutionStatus.FAILED.value, ExecutionStatus.CANCELLED.value]:
        raise HTTPException(status_code=400, detail=f"Cannot cancel {ex['status']} execution")
    
    ex["status"] = ExecutionStatus.CANCELLED.value
    ex["end_time"] = datetime.utcnow().isoformat() + "Z"

    return {"message": "Execution cancelled", "execution_id": execution_id}
