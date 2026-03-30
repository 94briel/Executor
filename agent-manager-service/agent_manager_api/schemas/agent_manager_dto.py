from enum import Enum
from typing import Optional, Dict, Any, List
from pydantic import BaseModel, Field


# ── Enums ──────────────────────────────────────────────────────────────

class TierName(str, Enum):
    WORKLOAD = "workload"
    VIRTUAL_ENV = "virtual_env"
    COMPUTE_HOST = "compute_host"


class ARLocation(str, Enum):
    LOCAL = "local"
    SERVER = "server"
    DEFINED_AGENT = "defined-agent"
    ALL = "all"


# ── Agent Models ───────────────────────────────────────────────────────

# Default Wazuh AR scripts -- used as selectable options in Swagger UI.
# Custom capabilities can also be added; these are just the built-in defaults.
WAZUH_DEFAULT_CAPABILITIES = [
    "firewall-drop",
    "host-deny",
    "disable-account",
    "route-null",
    "restart-wazuh",
    "netsh",
    "win_route-null",
]


class RegisterAgentRequest(BaseModel):
    """Register an agent and its AR capabilities in the inventory."""
    agent_name: str = Field(..., description="Wazuh agent name")
    description: str = Field(default="", description="Human-readable description of the agent")
    tier: Optional[TierName] = Field(default=None, description="Tier assignment (workload, virtual_env, compute_host)")
    monitored_assets: Dict[str, Any] = Field(
        default_factory=dict,
        description="Flexible dict of monitored asset types, e.g. {'containers': [...], 'vms': [...], 'servers': [...]}"
    )
    capabilities: List[str] = Field(
        default_factory=list,
        description=(
            "AR command names this agent can execute. "
            "Use GET /api/v1/capabilities to see all available defaults. "
            "Custom capability names are also accepted."
        ),
        json_schema_extra={
            "examples": [["firewall-drop", "host-deny"], ["disable-account", "route-null", "restart-wazuh"]],
            "items": {"enum": WAZUH_DEFAULT_CAPABILITIES}
        }
    )


class UpdateAgentRequest(BaseModel):
    """Partial update for an existing agent record."""
    description: Optional[str] = Field(default=None)
    tier: Optional[TierName] = Field(default=None)
    monitored_assets: Optional[Dict[str, Any]] = Field(default=None)
    capabilities: Optional[List[str]] = Field(
        default=None,
        description="AR command names. Use GET /api/v1/capabilities for available defaults.",
        json_schema_extra={
            "items": {"enum": WAZUH_DEFAULT_CAPABILITIES}
        }
    )


class AgentRecord(BaseModel):
    """Agent inventory record."""
    agent_name: str
    description: str = ""
    tier: Optional[str] = None
    monitored_assets: Dict[str, Any] = Field(default_factory=dict)
    capabilities: List[str] = Field(default_factory=list)


class AgentListResponse(BaseModel):
    agents: List[AgentRecord]
    total: int


class AgentMappingsResponse(BaseModel):
    """Executor-compatible agent-to-asset inventory format."""
    version: str = "1.0.0"
    description: str = "Agent-to-asset inventory from Agent Manager Service"
    agents: Dict[str, Dict[str, Any]]


# ── Command Registration ──────────────────────────────────────────────

class RegisterCommandRequest(BaseModel):
    """Register a custom AR script as a <command> on the Wazuh server."""
    name: str = Field(..., description="Command name (used in <command><name>)")
    executable: str = Field(..., description="Script or executable filename (e.g. 'custom-ar.py')")
    timeout_allowed: bool = Field(default=False, description="Whether the command supports stateful timeout/undo")
    extra_args: Optional[str] = Field(default=None, description="Extra arguments passed to the script")


class RegisterCommandResponse(BaseModel):
    name: str
    executable: str
    timeout_allowed: bool
    status: str = Field(description="'pending' until applied to Wazuh, then 'applied'")
    message: str


class CommandRecord(BaseModel):
    """Registered command record."""
    name: str
    executable: str
    timeout_allowed: bool
    extra_args: Optional[str] = None
    status: str = "pending"


class CommandListResponse(BaseModel):
    commands: List[CommandRecord]
    pending_count: int
    applied_count: int


# ── Active Response Configuration ─────────────────────────────────────

class ConfigureActiveResponseRequest(BaseModel):
    """Configure an <active-response> block on the Wazuh server."""
    command: str = Field(..., description="Command name (must be registered or built-in)")
    location: ARLocation = Field(default=ARLocation.LOCAL, description="Where the command executes")
    agent_id: Optional[str] = Field(default=None, description="Agent ID (required when location=defined-agent)")
    level: Optional[int] = Field(default=None, ge=1, le=16, description="Minimum alert level to trigger")
    rules_id: Optional[str] = Field(default=None, description="Comma-separated rule IDs that trigger this response")
    rules_group: Optional[str] = Field(default=None, description="Rule group that triggers this response")
    timeout: Optional[int] = Field(default=None, ge=0, description="Active response duration in seconds (0 = no timeout)")
    disabled: bool = Field(default=False, description="Whether the active response is disabled")


class ActiveResponseResponse(BaseModel):
    ar_id: str
    command: str
    location: str
    status: str = Field(description="'pending' until applied, then 'applied'")
    message: str


class ActiveResponseRecord(BaseModel):
    """Active response rule record."""
    ar_id: str
    command: str
    location: str
    agent_id: Optional[str] = None
    level: Optional[int] = None
    rules_id: Optional[str] = None
    rules_group: Optional[str] = None
    timeout: Optional[int] = None
    disabled: bool = False
    status: str = "pending"


class ActiveResponseListResponse(BaseModel):
    active_responses: List[ActiveResponseRecord]
    pending_count: int
    applied_count: int


# ── Config Apply ──────────────────────────────────────────────────────

class ApplyConfigRequest(BaseModel):
    """Apply pending configuration changes to the Wazuh server."""
    restart_manager: bool = Field(
        default=False,
        description="If true, restart Wazuh manager after applying. Causes brief service interruption."
    )


class ApplyConfigResponse(BaseModel):
    applied: bool
    commands_added: int
    active_responses_added: int
    manager_restarted: bool
    message: str


class PendingChangesResponse(BaseModel):
    commands: List[CommandRecord]
    active_responses: List[ActiveResponseRecord]
    dirty: bool = Field(description="True if there are unapplied changes")


class RestartResponse(BaseModel):
    restarted: bool
    message: str


# ── Tier Management ───────────────────────────────────────────────────

class UpdateTierRequest(BaseModel):
    """Update a tier's default AR capabilities."""
    default_ar_capabilities: List[str] = Field(
        default_factory=list,
        description="AR command names available to all agents in this tier. Use GET /api/v1/capabilities for defaults.",
        json_schema_extra={
            "items": {"enum": WAZUH_DEFAULT_CAPABILITIES}
        }
    )


class TierResponse(BaseModel):
    tier_name: str
    description: str
    wazuh_group_name: str
    default_ar_capabilities: List[str]
    monitoring_config: Dict[str, Any]
    absorbs_tier: Optional[str] = None


class TierListResponse(BaseModel):
    tiers: List[TierResponse]


# ── Capability Catalog ────────────────────────────────────────────────

class CapabilityEntry(BaseModel):
    """A known AR capability (built-in or custom)."""
    name: str
    executable: str
    description: str
    timeout_allowed: bool
    platforms: List[str] = Field(default_factory=list)
    source: str = Field(description="Origin: wazuh-builtin, wazuh-commands-config, or custom")


class CapabilityCatalogResponse(BaseModel):
    """Full catalog of available AR capabilities."""
    capabilities: List[CapabilityEntry]
    total: int


# ── Sync / Provisioning ─────────────────────────────────────────────

class AgentSyncResponse(BaseModel):
    """Lightweight response for the capability-sync sidecar polling loop."""
    agent_name: str
    capabilities: List[str]
    capabilities_hash: str = Field(
        description="SHA-256 hash of the sorted capabilities list. "
                    "The sidecar compares this to its locally cached hash "
                    "and only downloads scripts when the value changes."
    )
