import json
import uuid
import logging
from datetime import datetime
from typing import Optional
from fastapi import APIRouter, HTTPException, BackgroundTasks, Depends, Query

from executor_api.schemas.executor_dto import ExecutionRequest, DirectExecutionRequest, PipelineExecutionRequest, ExecutionResponse, ExecutionStatus
from executor_api.core.storage import executions
from executor_api.core.dependencies import verify_api_key, verify_elevated_api_key, get_playbook_client, get_mitigation_plan_client, get_wazuh_executor, PlaybookServiceClient
from executor_api.core.clients import MitigationPlanClient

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
        context = ex.get("context", {})

        agent_ids = await executor.resolve_agent_names_to_ids(agent_names)

        results = await executor.execute_playbook(
            playbook=playbook,
            agents=agent_ids,
            dry_run=False,
            context=context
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
    playbook_client: PlaybookServiceClient = Depends(get_playbook_client),
    executor: WazuhExecutor = Depends(get_wazuh_executor),
    api_key: str = Depends(verify_api_key)
):
    playbook = await playbook_client.get_playbook(request.playbook_id)
    
    if not playbook:
        raise HTTPException(
            status_code=404,
            detail=f"Playbook {request.playbook_id} not found in Playbook Service"
        )
    
    execution_id = f"exec--{uuid.uuid4()}"
    
    execution = {
        "execution_id": execution_id,
        "playbook_id": request.playbook_id,
        "playbook_name": playbook.get("name", "Unknown"),
        "playbook": playbook,
        "affected_agents": request.affected_agents,
        "priority": request.priority.value,
        "dry_run": False,
        "context": request.context or {},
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
    logger.info(f"Created REAL execution {execution_id} for playbook {request.playbook_id}")
    
    return ExecutionResponse(
        execution_id=execution_id,
        status="queued",
        message="Execution queued for REAL execution",
        playbook_id=request.playbook_id,
        playbook_name=playbook.get("name"),
        created_at=execution["created_at"]
    )

@router.post("/executions/pipeline", response_model=ExecutionResponse, tags=["Executions"])
async def pipeline_execution(
    request: PipelineExecutionRequest,
    background_tasks: BackgroundTasks,
    playbook_client: PlaybookServiceClient = Depends(get_playbook_client),
    mitigation_client: MitigationPlanClient = Depends(get_mitigation_plan_client),
    executor: WazuhExecutor = Depends(get_wazuh_executor),
    api_key: str = Depends(verify_api_key)
):
    """
    Full ANCILE pipeline: D3FEND reasoning -> CACAO playbook generation -> execution.

    1. Calls Mitigation Plan Service with attack_id + rule_level
    2. Calls Playbook Service to generate a CACAO playbook from the defenses
    3. Executes the generated playbook via Wazuh API
    """
    # Step 1: Get mitigation plan (D3FEND reasoning)
    logger.info(f"Pipeline: getting mitigation plan for {request.attack_id} (rule_level={request.rule_level})")
    plan = await mitigation_client.get_plan(
        attack_id=request.attack_id,
        rule_level=request.rule_level,
    )

    if not plan:
        raise HTTPException(status_code=502, detail="Mitigation Plan Service unavailable or returned no plan")

    playbook_ready = plan.get("playbook_ready_defenses", [])
    if not playbook_ready:
        raise HTTPException(status_code=422, detail=f"No playbook-ready defenses found for {request.attack_id}")

    # Filter to only defenses with a direct command mapping in wazuh_commands.json
    from executor_api.core.config import WAZUH_COMMANDS_CONFIG
    with open(WAZUH_COMMANDS_CONFIG) as f:
        commands_config = json.load(f)
    executable_techniques = set(commands_config.get("technique_commands", {}).keys())
    executable_defenses = [d for d in playbook_ready if d["technique_id"] in executable_techniques]
    if not executable_defenses:
        executable_defenses = playbook_ready  # fallback: use all if none match

    logger.info(
        f"Pipeline: {len(playbook_ready)} D3FEND defenses found, "
        f"{len(executable_defenses)} have command mappings: "
        f"{[d['technique_id'] for d in executable_defenses]}"
    )

    # Step 2: Generate CACAO playbook from executable defenses only
    playbook = await playbook_client.generate_playbook(
        name=f"Auto: {plan.get('name', request.attack_id)}",
        description=f"Auto-generated for {request.attack_id} (rule_level={request.rule_level})",
        severity=plan.get("severity", 7.0),
        priority=plan.get("severity", 7.0),
        defenses=executable_defenses,
    )

    if not playbook:
        raise HTTPException(status_code=502, detail="Playbook Service failed to generate playbook")

    playbook_id = playbook.get("id", "unknown")
    logger.info(f"Pipeline: generated playbook {playbook_id}")

    # Step 3: Queue execution (reuses existing background task)
    execution_id = f"exec--{uuid.uuid4()}"

    execution = {
        "execution_id": execution_id,
        "playbook_id": playbook_id,
        "playbook_name": playbook.get("name", "Auto-generated"),
        "playbook": playbook,
        "affected_agents": request.affected_agents,
        "priority": request.priority.value,
        "dry_run": False,
        "context": request.context or {},
        "status": ExecutionStatus.QUEUED.value,
        "created_at": datetime.utcnow().isoformat() + "Z",
        "start_time": None,
        "end_time": None,
        "steps_completed": 0,
        "steps_total": len(playbook.get("workflow", {}).get("steps", {})),
        "results": {},
        "pipeline": {
            "attack_id": request.attack_id,
            "rule_level": request.rule_level,
            "plan_id": plan.get("id"),
            "total_defenses": len(playbook_ready),
            "executable_defenses": len(executable_defenses),
            "techniques": [d["technique_id"] for d in executable_defenses],
        },
    }

    executions[execution_id] = execution
    background_tasks.add_task(execute_playbook_async, execution_id, executor)
    logger.info(f"Pipeline: queued execution {execution_id} for playbook {playbook_id}")

    return ExecutionResponse(
        execution_id=execution_id,
        status="queued",
        message=f"Pipeline execution queued: {len(executable_defenses)}/{len(playbook_ready)} executable defenses -> playbook {playbook_id}",
        playbook_id=playbook_id,
        playbook_name=playbook.get("name"),
        created_at=execution["created_at"],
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
        "results": ex.get("results", ex.get("result", {})),
        "context": ex.get("context", {})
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
                "priority": e.get("priority", "medium"),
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
