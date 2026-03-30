from fastapi import APIRouter, HTTPException, Depends
from agent_manager_api.core.dependencies import verify_api_key, verify_elevated_api_key, get_wazuh_config_manager
from agent_manager_api.services.wazuh_config_manager import WazuhConfigManager
from agent_manager_api.schemas.agent_manager_dto import (
    RegisterCommandRequest, RegisterCommandResponse,
    CommandRecord, CommandListResponse
)

router = APIRouter()


@router.post("/commands", tags=["Commands"], response_model=RegisterCommandResponse)
async def register_command(
    request: RegisterCommandRequest,
    manager: WazuhConfigManager = Depends(get_wazuh_config_manager),
    api_key: str = Depends(verify_elevated_api_key)
):
    """
    Register a custom AR script as a <command> on the Wazuh server.

    The command is staged in pending changes. Call POST /api/v1/config/apply
    to write it to the Wazuh Manager's ossec.conf.
    """
    result = manager.register_command(
        name=request.name,
        executable=request.executable,
        timeout_allowed=request.timeout_allowed,
        extra_args=request.extra_args
    )
    return RegisterCommandResponse(
        name=result["name"],
        executable=result.get("executable", request.executable),
        timeout_allowed=result.get("timeout_allowed", request.timeout_allowed),
        status=result["status"],
        message=result["message"]
    )


@router.get("/commands", tags=["Commands"], response_model=CommandListResponse)
async def list_commands(
    manager: WazuhConfigManager = Depends(get_wazuh_config_manager),
    api_key: str = Depends(verify_api_key)
):
    """List all registered commands (both pending and applied)."""
    all_cmds = manager.get_all_commands()

    records = [CommandRecord(**data) for data in all_cmds.values()]
    pending = sum(1 for r in records if r.status == "pending")
    applied = sum(1 for r in records if r.status == "applied")

    return CommandListResponse(
        commands=records,
        pending_count=pending,
        applied_count=applied
    )


@router.get("/commands/{command_name}", tags=["Commands"], response_model=CommandRecord)
async def get_command(
    command_name: str,
    manager: WazuhConfigManager = Depends(get_wazuh_config_manager),
    api_key: str = Depends(verify_api_key)
):
    """Get details of a specific registered command."""
    record = manager.get_command(command_name)
    if not record:
        raise HTTPException(status_code=404, detail=f"Command '{command_name}' not found")
    return CommandRecord(**record)


@router.delete("/commands/{command_name}", tags=["Commands"])
async def delete_command(
    command_name: str,
    manager: WazuhConfigManager = Depends(get_wazuh_config_manager),
    api_key: str = Depends(verify_elevated_api_key)
):
    """
    Remove a pending command. Only commands that have not been applied can be removed.

    Applied commands are part of the Wazuh ossec.conf and cannot be removed via this API.
    """
    record = manager.get_command(command_name)
    if not record:
        raise HTTPException(status_code=404, detail=f"Command '{command_name}' not found")
    if record.get("status") == "applied":
        raise HTTPException(
            status_code=409,
            detail=f"Command '{command_name}' is already applied to Wazuh and cannot be removed via this API"
        )

    removed = manager.remove_pending_command(command_name)
    if not removed:
        raise HTTPException(status_code=500, detail="Failed to remove command")

    return {"status": "removed", "command_name": command_name}
