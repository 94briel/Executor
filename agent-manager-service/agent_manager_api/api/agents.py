from typing import Optional
from fastapi import APIRouter, HTTPException, Depends, Query
from agent_manager_api.core.dependencies import verify_api_key, verify_elevated_api_key, get_wazuh_config_manager
from agent_manager_api.services.wazuh_config_manager import (
    WazuhConfigManager, agent_inventory, tier_manager, capability_catalog
)
from agent_manager_api.schemas.agent_manager_dto import (
    RegisterAgentRequest, UpdateAgentRequest, AgentRecord,
    AgentListResponse, AgentMappingsResponse,
    CapabilityEntry, CapabilityCatalogResponse
)

router = APIRouter()


@router.post("/agents", tags=["Agents"], response_model=AgentRecord)
async def register_agent(
    request: RegisterAgentRequest,
    api_key: str = Depends(verify_elevated_api_key)
):
    """
    Register a new agent in the inventory with its capabilities and monitored assets.

    If a tier is specified, the agent inherits that tier's default_ar_capabilities
    (merged with explicitly provided capabilities).
    """
    capabilities = list(request.capabilities)

    # Inherit tier capabilities if tier is assigned
    if request.tier:
        tier = tier_manager.get_tier(request.tier.value)
        if tier:
            tier_caps = tier.get("default_ar_capabilities", [])
            for cap in tier_caps:
                if cap not in capabilities:
                    capabilities.append(cap)

    record = agent_inventory.register_agent(
        agent_name=request.agent_name,
        description=request.description,
        tier=request.tier.value if request.tier else None,
        monitored_assets=request.monitored_assets,
        capabilities=capabilities
    )
    return AgentRecord(**record)


@router.get("/agents", tags=["Agents"], response_model=AgentListResponse)
async def list_agents(
    tier: Optional[str] = Query(None, description="Filter by tier name"),
    capability: Optional[str] = Query(None, description="Filter by AR capability"),
    api_key: str = Depends(verify_api_key)
):
    """List all registered agents, optionally filtered by tier or capability."""
    all_agents = agent_inventory.get_all_agents()

    results = []
    for name, record in all_agents.items():
        if tier and record.get("tier") != tier:
            continue
        if capability and capability not in record.get("capabilities", []):
            continue
        results.append(AgentRecord(**record))

    return AgentListResponse(agents=results, total=len(results))


@router.get("/agents/{agent_name}", tags=["Agents"], response_model=AgentRecord)
async def get_agent(
    agent_name: str,
    api_key: str = Depends(verify_api_key)
):
    """Get a specific agent by name."""
    record = agent_inventory.get_agent(agent_name)
    if not record:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_name}' not found")
    return AgentRecord(**record)


@router.put("/agents/{agent_name}", tags=["Agents"], response_model=AgentRecord)
async def update_agent(
    agent_name: str,
    request: UpdateAgentRequest,
    api_key: str = Depends(verify_elevated_api_key)
):
    """Update an existing agent's record."""
    existing = agent_inventory.get_agent(agent_name)
    if not existing:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_name}' not found")

    updates = {}
    if request.description is not None:
        updates["description"] = request.description
    if request.tier is not None:
        updates["tier"] = request.tier.value
    if request.monitored_assets is not None:
        updates["monitored_assets"] = request.monitored_assets
    if request.capabilities is not None:
        updates["capabilities"] = request.capabilities

    record = agent_inventory.update_agent(agent_name, updates)
    return AgentRecord(**record)


@router.delete("/agents/{agent_name}", tags=["Agents"])
async def delete_agent(
    agent_name: str,
    api_key: str = Depends(verify_elevated_api_key)
):
    """Remove an agent from the inventory."""
    removed = agent_inventory.remove_agent(agent_name)
    if not removed:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_name}' not found")
    return {"status": "removed", "agent_name": agent_name}


@router.get("/agent-mappings", tags=["Agents"], response_model=AgentMappingsResponse)
async def get_agent_mappings(
    api_key: str = Depends(verify_api_key)
):
    """
    Return agent-to-asset inventory in the format expected by the Executor Service.

    This is the endpoint that the executor's AgentManagerClient calls at
    GET /api/v1/agent-mappings to load agent capabilities and monitored assets.
    """
    return agent_inventory.get_agent_mappings()


@router.post("/agents/sync", tags=["Agents"])
async def sync_agents_from_wazuh(
    manager: WazuhConfigManager = Depends(get_wazuh_config_manager),
    api_key: str = Depends(verify_elevated_api_key)
):
    """
    Manually trigger a sync of active agents from Wazuh Manager into the local inventory.
    Useful when the startup sync failed or new agents were added to Wazuh after startup.
    """
    import os
    added = await manager.sync_agents_from_wazuh()
    agent_mappings_path = os.getenv("AGENT_MAPPINGS_CONFIG", "/app/data/agent_mappings.json")
    agent_inventory.save_to_file(agent_mappings_path)
    return {
        "status": "ok",
        "new_agents_added": added,
        "total_agents": len(agent_inventory.get_all_agents())
    }


# ── Capability Catalog ─────────────────────────────────────────────────

@router.get("/capabilities", tags=["Capabilities"], response_model=CapabilityCatalogResponse)
async def list_capabilities(
    source: Optional[str] = Query(
        None,
        description="Filter by source: wazuh-builtin, wazuh-commands-config, custom"
    ),
    api_key: str = Depends(verify_api_key)
):
    """
    List all known AR capabilities that can be assigned to agents.

    Returns default Wazuh AR scripts (firewall-drop, host-deny, etc.),
    project-specific commands from wazuh_commands.json, and any custom
    commands registered at runtime.

    Use this endpoint to discover available capability names when
    registering or updating agents via POST/PUT /api/v1/agents.
    """
    all_caps = capability_catalog.get_all()

    if source:
        all_caps = [c for c in all_caps if c.get("source") == source]

    return CapabilityCatalogResponse(
        capabilities=[CapabilityEntry(**c) for c in all_caps],
        total=len(all_caps)
    )
