from fastapi import APIRouter, HTTPException, Depends
from agent_manager_api.core.dependencies import verify_api_key, verify_elevated_api_key
from agent_manager_api.services.wazuh_config_manager import tier_manager, agent_inventory
from agent_manager_api.schemas.agent_manager_dto import (
    UpdateTierRequest, TierResponse, TierListResponse, AgentRecord, AgentListResponse
)

router = APIRouter()


def _tier_to_response(tier_name: str, tier_data: dict) -> TierResponse:
    return TierResponse(
        tier_name=tier_name,
        description=tier_data.get("description", ""),
        wazuh_group_name=tier_data.get("wazuh_group_name", ""),
        default_ar_capabilities=tier_data.get("default_ar_capabilities", []),
        monitoring_config=tier_data.get("monitoring_config", {}),
        absorbs_tier=tier_data.get("absorbs_tier")
    )


@router.get("/tiers", tags=["Tiers"], response_model=TierListResponse)
async def list_tiers(api_key: str = Depends(verify_api_key)):
    """List all tier configurations."""
    all_tiers = tier_manager.get_all_tiers()
    return TierListResponse(
        tiers=[_tier_to_response(name, data) for name, data in all_tiers.items()]
    )


@router.get("/tiers/{tier_name}", tags=["Tiers"], response_model=TierResponse)
async def get_tier(tier_name: str, api_key: str = Depends(verify_api_key)):
    """Get a specific tier configuration."""
    tier = tier_manager.get_tier(tier_name)
    if not tier:
        raise HTTPException(status_code=404, detail=f"Tier '{tier_name}' not found")
    return _tier_to_response(tier_name, tier)


@router.put("/tiers/{tier_name}", tags=["Tiers"], response_model=TierResponse)
async def update_tier(
    tier_name: str,
    request: UpdateTierRequest,
    api_key: str = Depends(verify_elevated_api_key)
):
    """Update a tier's default AR capabilities."""
    updated = tier_manager.update_tier_capabilities(tier_name, request.default_ar_capabilities)
    if not updated:
        raise HTTPException(status_code=404, detail=f"Tier '{tier_name}' not found")
    return _tier_to_response(tier_name, updated)


@router.get("/tiers/{tier_name}/agents", tags=["Tiers"], response_model=AgentListResponse)
async def list_agents_in_tier(
    tier_name: str,
    api_key: str = Depends(verify_api_key)
):
    """List all agents assigned to a specific tier."""
    tier = tier_manager.get_tier(tier_name)
    if not tier:
        raise HTTPException(status_code=404, detail=f"Tier '{tier_name}' not found")

    agents = tier_manager.get_agents_in_tier(tier_name)
    return AgentListResponse(
        agents=[AgentRecord(**a) for a in agents],
        total=len(agents)
    )
