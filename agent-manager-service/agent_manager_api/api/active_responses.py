from fastapi import APIRouter, HTTPException, Depends
from agent_manager_api.core.dependencies import verify_api_key, verify_elevated_api_key, get_wazuh_config_manager
from agent_manager_api.services.wazuh_config_manager import WazuhConfigManager, WazuhConfigError
from agent_manager_api.schemas.agent_manager_dto import (
    ConfigureActiveResponseRequest, ActiveResponseResponse,
    ActiveResponseRecord, ActiveResponseListResponse,
    ApplyConfigRequest, ApplyConfigResponse,
    PendingChangesResponse, CommandRecord, RestartResponse
)

router = APIRouter()


# ── Active Response CRUD ───────────────────────────────────────────────

@router.post("/active-responses", tags=["Active Responses"], response_model=ActiveResponseResponse)
async def configure_active_response(
    request: ConfigureActiveResponseRequest,
    manager: WazuhConfigManager = Depends(get_wazuh_config_manager),
    api_key: str = Depends(verify_elevated_api_key)
):
    """
    Configure an <active-response> block on the Wazuh server.

    The rule is staged in pending changes. Call POST /api/v1/config/apply
    to write it to the Wazuh Manager's ossec.conf.

    The referenced command must be either already registered via POST /api/v1/commands
    or a built-in Wazuh command.
    """
    if request.location == "defined-agent" and not request.agent_id:
        raise HTTPException(
            status_code=400,
            detail="agent_id is required when location is 'defined-agent'"
        )

    if not request.level and not request.rules_id and not request.rules_group:
        raise HTTPException(
            status_code=400,
            detail="At least one trigger must be specified: level, rules_id, or rules_group"
        )

    result = manager.configure_active_response(
        command=request.command,
        location=request.location.value,
        agent_id=request.agent_id,
        level=request.level,
        rules_id=request.rules_id,
        rules_group=request.rules_group,
        timeout=request.timeout,
        disabled=request.disabled
    )
    return ActiveResponseResponse(
        ar_id=result["ar_id"],
        command=result["command"],
        location=result["location"],
        status=result["status"],
        message=result["message"]
    )


@router.get("/active-responses", tags=["Active Responses"], response_model=ActiveResponseListResponse)
async def list_active_responses(
    manager: WazuhConfigManager = Depends(get_wazuh_config_manager),
    api_key: str = Depends(verify_api_key)
):
    """List all configured active-response rules (both pending and applied)."""
    all_ars = manager.get_all_active_responses()

    records = [ActiveResponseRecord(**data) for data in all_ars.values()]
    pending = sum(1 for r in records if r.status == "pending")
    applied = sum(1 for r in records if r.status == "applied")

    return ActiveResponseListResponse(
        active_responses=records,
        pending_count=pending,
        applied_count=applied
    )


@router.delete("/active-responses/{ar_id}", tags=["Active Responses"])
async def delete_active_response(
    ar_id: str,
    manager: WazuhConfigManager = Depends(get_wazuh_config_manager),
    api_key: str = Depends(verify_elevated_api_key)
):
    """
    Remove a pending active-response rule.

    Only rules that have not been applied can be removed. Applied rules are part
    of the Wazuh ossec.conf and cannot be removed via this API.
    """
    record = manager.get_active_response(ar_id)
    if not record:
        raise HTTPException(status_code=404, detail=f"Active response '{ar_id}' not found")
    if record.get("status") == "applied":
        raise HTTPException(
            status_code=409,
            detail=f"Active response '{ar_id}' is already applied to Wazuh and cannot be removed via this API"
        )

    removed = manager.remove_pending_active_response(ar_id)
    if not removed:
        raise HTTPException(status_code=500, detail="Failed to remove active response")

    return {"status": "removed", "ar_id": ar_id}


# ── Config Apply & Restart ─────────────────────────────────────────────

@router.get("/config/pending", tags=["Configuration"], response_model=PendingChangesResponse)
async def get_pending_changes(
    manager: WazuhConfigManager = Depends(get_wazuh_config_manager),
    api_key: str = Depends(verify_api_key)
):
    """View all pending (unapplied) configuration changes."""
    pending = manager.get_pending_changes()
    return PendingChangesResponse(
        commands=[CommandRecord(**c) for c in pending.get("commands", [])],
        active_responses=[ActiveResponseRecord(**ar) for ar in pending.get("active_responses", [])],
        dirty=pending.get("dirty", False)
    )


@router.post("/config/apply", tags=["Configuration"], response_model=ApplyConfigResponse)
async def apply_config(
    request: ApplyConfigRequest,
    manager: WazuhConfigManager = Depends(get_wazuh_config_manager),
    api_key: str = Depends(verify_elevated_api_key)
):
    """
    Apply all pending command and active-response changes to the Wazuh server.

    Performs a read-merge-write cycle against the Wazuh Manager API:
    1. Reads current ossec.conf configuration
    2. Merges pending commands and active-responses (skips duplicates)
    3. Writes the merged configuration back

    If restart_manager is true, the Wazuh manager will be restarted after applying.
    WARNING: A restart causes a brief service interruption.
    """
    try:
        result = await manager.apply_pending_changes(restart=request.restart_manager)
        return ApplyConfigResponse(**result)
    except WazuhConfigError as e:
        raise HTTPException(status_code=502, detail=e.message)


@router.post("/config/restart", tags=["Configuration"], response_model=RestartResponse)
async def restart_wazuh_manager(
    manager: WazuhConfigManager = Depends(get_wazuh_config_manager),
    api_key: str = Depends(verify_elevated_api_key)
):
    """
    Restart the Wazuh Manager to apply configuration changes.

    This is separate from the apply endpoint for cases where the operator
    wants to restart independently (e.g., after manual config edits).
    WARNING: Causes a brief service interruption.
    """
    result = await manager.restart_manager()
    return RestartResponse(
        restarted=result.get("restarted", False),
        message=result.get("message", "")
    )
