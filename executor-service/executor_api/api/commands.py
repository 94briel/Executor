from fastapi import APIRouter, HTTPException, Depends
from executor_api.core.dependencies import verify_api_key

from executor_api.services.wazuh_executor import command_mappings, get_wazuh_command_for_defense

router = APIRouter()

@router.get("/commands", tags=["Commands"])
async def list_available_commands(api_key: str = Depends(verify_api_key)):
    """List all available Wazuh command mappings."""
    try:
        mappings = command_mappings.get_all_mappings()
        return {
            "technique_commands": list(mappings.get("technique_commands", {}).keys()),
            "category_commands": list(mappings.get("category_commands", {}).keys()),
            "built_in_commands": list(mappings.get("built_in_commands", {}).keys())
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.get("/commands/{d3fend_id}", tags=["Commands"])
async def get_command_mapping(
    d3fend_id: str,
    api_key: str = Depends(verify_api_key)
):
    """Get Wazuh command mapping for a D3FEND technique."""
    try:
        mapping = get_wazuh_command_for_defense(d3fend_id)
        return mapping
    except Exception as e:
        raise HTTPException(status_code=404, detail=str(e))
