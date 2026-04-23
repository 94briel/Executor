"""
CACAO Formatter Module
"""

import json
import uuid
import logging
import os
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional, Any, Union
from pydantic import BaseModel, Field, field_validator, model_validator
from enum import Enum

logger = logging.getLogger(__name__)

CACAO_SPEC_VERSION = "cacao-2.0"

# Default STIX Identity ID for the SOAR system (deterministic UUID5)
DEFAULT_IDENTITY = "identity--" + str(uuid.uuid5(uuid.NAMESPACE_URL, "ancile-soar-system"))


class PlaybookType(str, Enum):
    """CACAO Playbook Types (playbook-type-ov vocabulary)"""
    ATTACK = "attack"
    DETECTION = "detection"
    ENGAGEMENT = "engagement"
    INVESTIGATION = "investigation"
    MITIGATION = "mitigation"
    NOTIFICATION = "notification"
    PREVENTION = "prevention"
    REMEDIATION = "remediation"


class StepType(str, Enum):
    """CACAO Workflow Step Types"""
    START = "start"
    END = "end"
    ACTION = "action"
    PLAYBOOK_ACTION = "playbook-action"
    PARALLEL = "parallel"
    IF_CONDITION = "if-condition"
    WHILE_CONDITION = "while-condition"
    SWITCH_CONDITION = "switch-condition"


class CommandType(str, Enum):
    """CACAO Command Types (command-type-ov vocabulary)"""
    MANUAL = "manual"
    HTTP_API = "http-api"
    SSH = "ssh"
    BASH = "bash"
    OPENC2_HTTP = "openc2-http"
    ATTACK_CMD = "attack-cmd"
    SIGMA = "sigma"
    JUPYTER = "jupyter"
    KESTREL = "kestrel"
    YARA = "yara"


class AgentTargetType(str, Enum):
    """CACAO Agent-Target Types (agent-target-type-ov vocabulary)"""
    GROUP = "group"
    INDIVIDUAL = "individual"
    LOCATION = "location"
    ORGANIZATION = "organization"
    SECTOR = "sector"
    HTTP_API = "http-api"
    LINUX = "linux"
    NET_ADDRESS = "net-address"
    SECURITY_CATEGORY = "security-category"
    SSH = "ssh"


class VariableType(str, Enum):
    """CACAO Variable Types (variable-type-ov vocabulary)"""
    BOOL = "bool"
    DICTIONARY = "dictionary"
    FLOAT = "float"
    HEXSTRING = "hexstring"
    INTEGER = "integer"
    IPV4_ADDR = "ipv4-addr"
    IPV6_ADDR = "ipv6-addr"
    LONG = "long"
    MAC_ADDR = "mac-addr"
    STRING = "string"
    URI = "uri"
    UUID = "uuid"


class SecurityCategoryType(str, Enum):
    """CACAO Security Category Types (security-category-type-ov)"""
    AV = "av"
    CONTENT_GATEWAY = "content-gateway"
    EDR = "edr"
    FIREWALL = "firewall"
    IDS = "ids"
    IPS = "ips"
    PROXY = "proxy"
    ROUTER = "router"
    SIEM = "siem"
    SOAR = "soar"
    SWITCH = "switch"
    TIP = "tip"
    WAF = "waf"
    XDR = "xdr"


# ============================================================================
# CACAO DATA TYPES
# ============================================================================

class Variable(BaseModel):
    """CACAO Variable"""
    type: VariableType = Field(..., description="Variable type from variable-type-ov")
    description: Optional[str] = Field(None, description="Description of this variable")
    value: Optional[str] = Field(None, description="Variable value as JSON string")
    constant: bool = Field(default=False, description="If true, variable is immutable")


class ExternalReference(BaseModel):
    """CACAO External Reference"""
    name: str = Field(..., description="Name of external reference")
    description: Optional[str] = Field(None)
    source: Optional[str] = Field(None, description="Source of the reference")
    url: Optional[str] = Field(None, description="URL of the reference")
    external_id: Optional[str] = Field(None, description="External identifier")
    reference_id: Optional[str] = Field(None)


class CivicLocation(BaseModel):
    """CACAO Civic Location"""
    name: Optional[str] = Field(None)
    description: Optional[str] = Field(None)
    building_details: Optional[str] = Field(None)
    network_details: Optional[str] = Field(None)
    region: Optional[str] = Field(None)
    country: Optional[str] = Field(None)
    administrative_area: Optional[str] = Field(None)
    city: Optional[str] = Field(None)
    street_address: Optional[str] = Field(None)
    postal_code: Optional[str] = Field(None)


# ============================================================================
# CACAO v2.0 COMMANDS
# ============================================================================

class Command(BaseModel):
    """CACAO Command Data
    Commands define the actual work to be executed by an agent against targets.
    """
    type: CommandType = Field(..., description="Command type from command-type-ov")
    command: str = Field(..., description="The command to execute")
    command_b64: Optional[str] = Field(None, description="Base64 encoded command")
    description: Optional[str] = Field(None, description="Human-readable description")
    version: Optional[str] = Field(None, description="Version of command format")
    
    # HTTP-API specific
    headers: Optional[Dict[str, str]] = Field(None, description="HTTP headers")
    content: Optional[str] = Field(None, description="HTTP body content")
    content_b64: Optional[str] = Field(None, description="Base64 encoded body")
    
    playbook_activity: Optional[str] = Field(None, description="Activity type for auditing")


# ============================================================================
# CACAO v2.0 AGENTS AND TARGETS 
# ============================================================================

class AgentTarget(BaseModel):
    """CACAO Agent-Target Base
    agents in this case execute commands; targets are what commands execute against.
    Both use the same base structure with type-specific extensions.
    """
    type: AgentTargetType = Field(..., description="Agent-target type from vocabulary")
    name: str = Field(..., description="Display name for this agent/target")
    description: Optional[str] = Field(None, description="Detailed description")
    location: Optional[CivicLocation] = Field(None, description="Physical location")
    
    # HTTP-API type specific properties
    http_url: Optional[str] = Field(None, description="Base URL for HTTP API")
    http_auth_type: Optional[str] = Field(None, description="Auth type: basic, oauth2, etc.")
    user_id: Optional[str] = Field(None, description="Username (use variable reference)")
    password: Optional[str] = Field(None, description="Password (use variable reference)")
    token: Optional[str] = Field(None, description="Bearer token (use variable reference)")
    oauth_header: Optional[str] = Field(None, description="OAuth header")
    category: Optional[List[str]] = Field(None, description="Security category types")
    
    # Linux type specific properties
    address: Optional[Dict[str, List[str]]] = Field(
        None, 
        description="Address dict with keys: ipv4, ipv6, l2mac, vlan, url"
    )
    port: Optional[str] = Field(None, description="TCP port (default 22 for SSH)")
    
    # For contact information
    contact: Optional[Dict[str, str]] = Field(None, description="Contact information")


class HttpApiAgent(AgentTarget):
    """Specialized HTTP-API Agent/Target"""
    type: AgentTargetType = Field(default=AgentTargetType.HTTP_API)
    http_url: str = Field(..., description="Base URL for HTTP API")
    http_auth_type: Optional[str] = Field(default="bearer")
    category: List[str] = Field(default_factory=lambda: ["soar"])


# ============================================================================
# CACAO v2.0 WORKFLOW STEPS
# ============================================================================

class WorkflowStepBase(BaseModel):
    """CACAO Workflow Step Common Properties
    
    Note: The step identifier is the dictionary KEY in the workflow,
    NOT a field within the step object itself (per spec).
    """
    type: StepType = Field(..., description="Step type")
    name: Optional[str] = Field(None, description="Step name for display")
    description: Optional[str] = Field(None, description="Step description")
    external_references: Optional[List[ExternalReference]] = Field(None)
    delay: Optional[int] = Field(None, ge=0, description="Delay before execution (ms)")
    timeout: Optional[int] = Field(None, ge=0, description="Step timeout (ms)")
    step_variables: Optional[Dict[str, Variable]] = Field(
        None, 
        description="Local variables for this step"
    )
    owner: Optional[str] = Field(None, description="STIX Identity ID of step owner")
    
    # Flow control - mutually exclusive groups
    on_completion: Optional[str] = Field(None, description="Next step on completion")
    on_success: Optional[str] = Field(None, description="Next step on success")
    on_failure: Optional[str] = Field(None, description="Next step on failure")
    
    @model_validator(mode='after')
    def validate_flow_control(self):
        """Validate mutual exclusivity of flow control properties"""
        if self.on_completion and (self.on_success or self.on_failure):
            raise ValueError(
                "on_completion is mutually exclusive with on_success/on_failure"
            )
        return self


class StartStep(WorkflowStepBase):
    """CACAO Start Step"""
    type: StepType = Field(default=StepType.START)


class EndStep(WorkflowStepBase):
    """CACAO End Step
    """
    type: StepType = Field(default=StepType.END)
    on_completion: None = Field(default=None)
    on_success: None = Field(default=None)
    on_failure: None = Field(default=None)


class ActionStep(WorkflowStepBase):
    """CACAO Action Step are the commands to be executed by an agent against targets.
    """
    type: StepType = Field(default=StepType.ACTION)
    commands: List[Command] = Field(..., description="Commands to execute (required)")
    agent: str = Field(..., description="ID reference to agent_definitions (required)")
    targets: Optional[List[str]] = Field(
        None, 
        description="List of ID references to target_definitions"
    )
    in_args: Optional[List[str]] = Field(
        None, 
        description="Variable names used by this step"
    )
    out_args: Optional[List[str]] = Field(
        None, 
        description="Variable names returned from this step"
    )


class ParallelStep(WorkflowStepBase):
    """CACAO Parallel Step"""
    type: StepType = Field(default=StepType.PARALLEL)
    next_steps: List[str] = Field(..., description="Steps to execute in parallel")


class PlaybookActionStep(WorkflowStepBase):
    """CACAO Playbook Action Step (section 4)"""
    type: StepType = Field(default=StepType.PLAYBOOK_ACTION)
    playbook_id: str = Field(..., description="Referenced playbook ID")
    playbook_version: Optional[str] = Field(None, description="Playbook version timestamp")
    in_args: Optional[List[str]] = Field(None)
    out_args: Optional[List[str]] = Field(None)


# Union type for all step types
WorkflowStep = Union[StartStep, EndStep, ActionStep, ParallelStep, PlaybookActionStep, WorkflowStepBase]


# ============================================================================
# CACAO v2.0 PLAYBOOK
# ============================================================================

class CACAOPlaybook(BaseModel):
    """
    The top-level playbook object containing all workflow logic,
    agent/target definitions, and variables.
    """
    # Required properties
    type: str = Field(default="playbook", description="MUST be 'playbook'")
    spec_version: str = Field(default=CACAO_SPEC_VERSION, description="CACAO spec version")
    id: str = Field(..., description="Unique playbook identifier (playbook--uuid)")
    name: str = Field(..., description="Playbook name")
    playbook_types: List[str] = Field(..., description="Types from playbook-type-ov")
    created_by: str = Field(..., description="STIX Identity ID of creator")
    created: str = Field(..., description="Creation timestamp (RFC 3339)")
    modified: str = Field(..., description="Last modified timestamp (RFC 3339)")
    workflow_start: str = Field(..., description="ID of the start step")
    workflow: Dict[str, Any] = Field(..., description="Workflow steps dictionary")
    
    # Optional metadata
    description: Optional[str] = Field(None, description="Playbook description")
    valid_from: Optional[str] = Field(None, description="Validity start time")
    valid_until: Optional[str] = Field(None, description="Validity end time")
    derived_from: Optional[List[str]] = Field(None, description="Parent playbook IDs")
    severity: Optional[int] = Field(None, ge=0, le=100, description="Severity 0-100")
    impact: Optional[int] = Field(None, ge=0, le=100, description="Impact 0-100")
    labels: Optional[List[str]] = Field(None, description="Descriptive labels")
    external_references: Optional[List[ExternalReference]] = Field(None)
    
    # Variables
    playbook_variables: Optional[Dict[str, Variable]] = Field(
        None, 
        description="Global variables for the playbook"
    )
    
    # Agent and Target definitions
    agent_definitions: Optional[Dict[str, AgentTarget]] = Field(
        None,
        description="Agents that execute commands"
    )
    target_definitions: Optional[Dict[str, AgentTarget]] = Field(
        None,
        description="Targets that commands execute against"
    )
    
    # Workflow exception handling
    workflow_exception: Optional[str] = Field(
        None, 
        description="Step ID for exception handling"
    )
    
    # Extension support
    playbook_extensions: Optional[Dict[str, Any]] = Field(None)
    
    @field_validator('id')
    @classmethod
    def validate_playbook_id(cls, v: str) -> str:
        if not v.startswith('playbook--'):
            raise ValueError("Playbook ID MUST start with 'playbook--'")
        return v
    
    @field_validator('workflow_start')
    @classmethod
    def validate_workflow_start(cls, v: str) -> str:
        if not v.startswith('start--'):
            raise ValueError("workflow_start MUST reference a start step (start--uuid)")
        return v
    
    class Config:
        json_encoders = {
            datetime: lambda v: v.isoformat() + "Z"
        }


# ============================================================================
# IDENTIFIER GENERATORS
# ============================================================================

def generate_id(prefix: str) -> str:
    """Generate CACAO identifier: type--uuid format"""
    return f"{prefix}--{str(uuid.uuid4())}"


def generate_playbook_id() -> str:
    return generate_id("playbook")


def generate_step_id(step_type: StepType) -> str:
    """Generate step ID based on type"""
    type_prefix_map = {
        StepType.START: "start",
        StepType.END: "end",
        StepType.ACTION: "action",
        StepType.PLAYBOOK_ACTION: "playbook-action",
        StepType.PARALLEL: "parallel",
        StepType.IF_CONDITION: "if-condition",
        StepType.WHILE_CONDITION: "while-condition",
        StepType.SWITCH_CONDITION: "switch-condition",
    }
    prefix = type_prefix_map.get(step_type, "step")
    return generate_id(prefix)


def generate_agent_id(agent_type: AgentTargetType) -> str:
    return generate_id(agent_type.value)


def generate_target_id(target_type: AgentTargetType) -> str:
    return generate_id(target_type.value)


# ============================================================================
# VARIABLE HELPERS
# ============================================================================

def create_variable(
    var_type: VariableType,
    value: Optional[str] = None,
    description: Optional[str] = None,
    constant: bool = False
) -> Variable:
    """Create a CACAO variable with proper format."""
    return Variable(
        type=var_type,
        value=value,
        description=description,
        constant=constant
    )


def variable_reference(var_name: str) -> str:
    """
    Create a variable reference string.
    
    Variables MUST be prefixed/suffixed with __ and use :value suffix when referenced.
    Example: __ip_address__ -> __ip_address__:value
    """
    # Ensure proper format
    if not var_name.startswith("__"):
        var_name = f"__{var_name}"
    if not var_name.endswith("__"):
        var_name = f"{var_name}__"
    return f"{var_name}:value"


# ============================================================================
# COMMAND CONFIG LOADER
# ============================================================================

def _load_commands_config(config_path: str) -> Dict[str, Any]:
    """
    Load wazuh_commands.json — the single source of truth for command mappings.
    """
    path = Path(config_path)
    if not path.exists():
        raise FileNotFoundError(
            f"Wazuh commands config file not found: {path}. "
            f"This file is required for mapping D3FEND techniques to Wazuh active response commands."
        )
    
    with open(path, 'r') as f:
        config = json.load(f)
    
    required_keys = ["technique_commands", "category_commands", "built_in_commands"]
    missing = [k for k in required_keys if k not in config]
    if missing:
        raise ValueError(f"Config missing required keys: {missing}")
    
    logger.info(f"Loaded {len(config['technique_commands'])} technique mappings from {path}")
    return config


# ============================================================================
# CACAO FORMATTER
# ============================================================================

class CACAOFormatter:
    """
    Formatter that converts D3FEND defensive techniques into CACAO v2.0 playbooks.
    
    Generates fully compliant CACAO playbooks with:
    - Proper agent_definitions (SOAR system as executor)
    - Proper target_definitions (Wazuh Manager)
    - Variable support for credentials and runtime data
    - Correct workflow step structure with agent references
    """
    
    def __init__(
        self,
        wazuh_config: Dict[str, str],
        commands_config_path: Optional[str] = None
    ):
        """
        Initialize the CACAO formatter.
        
        Args:
            wazuh_config: Must contain 'manager_url' key.
            commands_config_path: Path to wazuh_commands.json.
        """
        if not wazuh_config or "manager_url" not in wazuh_config:
            raise ValueError("wazuh_config must contain 'manager_url'")
        
        self.wazuh_config = wazuh_config
        self.created_by = DEFAULT_IDENTITY
        self.default_timeout = 60000  # 60 seconds
        
        # Load command mappings
        config_path = commands_config_path or os.getenv("WAZUH_COMMANDS_CONFIG")
        if not config_path:
            raise ValueError(
                "Commands config path required. Set WAZUH_COMMANDS_CONFIG env var."
            )
        self._commands_config = _load_commands_config(config_path)
        self._technique_commands = self._commands_config["technique_commands"]
        self._category_commands = self._commands_config["category_commands"]
        
        # Pre-generate stable IDs for agents and targets
        self._soar_agent_id = "http-api--" + str(
            uuid.uuid5(uuid.NAMESPACE_URL, "ancile-soar-executor")
        )
        self._wazuh_target_id = "http-api--" + str(
            uuid.uuid5(uuid.NAMESPACE_URL, wazuh_config["manager_url"])
        )
    
    def create_playbook(
        self,
        defensive_techniques: List[Dict[str, str]],
        metadata: Optional[Dict[str, Any]] = None
    ) -> CACAOPlaybook:
        """
        Create a CACAO v2.0 compliant playbook from D3FEND defensive techniques.
        
        Args:
            defensive_techniques: List of D3FEND techniques with keys:
                - technique_id: D3FEND ID (e.g., "D3-NI")
                - name: Technique name
                - category: Defense category (harden, isolate, evict, restore)
                - description: Optional description
            metadata: Optional playbook metadata overrides
        
        Returns:
            Fully compliant CACAO playbook
        """
        metadata = metadata or {}
        playbook_id = generate_playbook_id()
        current_time = datetime.utcnow().isoformat() + "Z"
        
        # Generate agent and target definitions
        agent_definitions = self._create_agent_definitions()
        target_definitions = self._create_target_definitions()
        playbook_variables = self._create_playbook_variables()

        for var in metadata.get("variables", []):
            key = var["name"] if var["name"].startswith("__") else f"__{var['name']}__"
            if key in playbook_variables:
                playbook_variables[key] = playbook_variables[key].model_copy(update={"value": var["value"]})

        # Generate workflow steps
        workflow, start_step_id = self._build_workflow(
            defensive_techniques, 
            self._soar_agent_id,
            self._wazuh_target_id
        )
        
        # Build playbook
        playbook = CACAOPlaybook(
            id=playbook_id,
            name=metadata.get("name") or f"Mitigation Playbook",
            description=metadata.get("description") or 
                f"Automated CACAO mitigation playbook. "
                f"Generated from D3FEND defensive techniques.",
            playbook_types=[PlaybookType.MITIGATION.value, PlaybookType.REMEDIATION.value],
            created_by=self.created_by,
            created=current_time,
            modified=current_time,
            workflow_start=start_step_id,
            workflow=workflow,
            agent_definitions=agent_definitions,
            target_definitions=target_definitions,
            playbook_variables=playbook_variables,
            severity=metadata.get("severity", 50),
            labels=[
                f"automated-response",
                "d3fend-based",
                "wazuh-active-response"
            ],
            external_references=[
                ExternalReference(
                    name="MITRE D3FEND",
                    source="mitre-d3fend",
                    url="https://d3fend.mitre.org/"
                )
            ]
        )
        
        return playbook
    
    def _create_agent_definitions(self) -> Dict[str, AgentTarget]:
        """Create agent definitions per CACAO.
        
        The SOAR system acts as the agent that executes commands.
        """
        address = {"url": [self.wazuh_config["manager_url"]]}
        if "manager_ip" in self.wazuh_config:
            address["ipv4"] = [self.wazuh_config["manager_ip"]]

        return {
            self._soar_agent_id: AgentTarget(
                type=AgentTargetType.HTTP_API,
                name="ANCILE SOAR Executor",
                description="Automated SOAR system that executes playbook commands via Wazuh API",
                http_url=self.wazuh_config["manager_url"],
                http_auth_type="bearer",
                token=variable_reference("wazuh_api_token"),
                address=address,
                category=[SecurityCategoryType.SOAR.value]
            )
        }
    
    def _create_target_definitions(self) -> Dict[str, AgentTarget]:
        """Create target definitions per CACAO.
        
        The Wazuh Manager is the target that receives commands.
        """
        address = {"url": [self.wazuh_config["manager_url"]]}
        if "manager_ip" in self.wazuh_config:
            address["ipv4"] = [self.wazuh_config["manager_ip"]]
        
        return {
            self._wazuh_target_id: AgentTarget(
                type=AgentTargetType.HTTP_API,
                name="Wazuh Manager",
                description="Wazuh SIEM/XDR Manager API endpoint for active response commands",
                http_url=self.wazuh_config["manager_url"],
                http_auth_type="bearer",
                token=variable_reference("wazuh_api_token"),
                address=address,
                category=[
                    SecurityCategoryType.SIEM.value,
                    SecurityCategoryType.XDR.value,
                    SecurityCategoryType.EDR.value
                ]
            )
        }
    
    def _create_playbook_variables(self) -> Dict[str, Variable]:
        """Create playbook-level variables per CACAO"""
        return {
            "__wazuh_api_token__": Variable(
                type=VariableType.STRING,
                description="Wazuh API JWT token for authentication",
                value=None,  # To be populated at runtime
                constant=False
            ),
            "__wazuh_api_user__": Variable(
                type=VariableType.STRING,
                description="Wazuh API username",
                value=None,
                constant=False
            ),
            "__target_agents__": Variable(
                type=VariableType.STRING,
                description="Comma-separated list of Wazuh agent IDs to target",
                value=None,
                constant=False
            ),
            "__execution_mode__": Variable(
                type=VariableType.STRING,
                description="Execution mode: 'live' or 'dry-run'",
                value="dry-run",
                constant=False
            ),
            "__source_ip__": Variable(
                type=VariableType.IPV4_ADDR,
                description="Source IP address from alert (for firewall rules)",
                value=None,
                constant=False
            ),
            "__target_user__": Variable(
                type=VariableType.STRING,
                description="Target username (for account actions)",
                value=None,
                constant=False
            ),
            "__container_name__": Variable(
                type=VariableType.STRING,
                description="Docker container name to restart (for D3-SR / restart-container)",
                value=None,
                constant=False
            ),
            "__db_type__": Variable(
                type=VariableType.STRING,
                description="Database type for cache flush (for D3-ANCI / clear-db-cache): redis | mysql | postgresql | mongodb",
                value="redis",
                constant=False
            )
        }
    
    def _build_workflow(
        self,
        defensive_techniques: List[Dict[str, str]],
        agent_id: str,
        target_id: str
    ) -> tuple[Dict[str, Any], str]:
        """
        Build workflow steps dictionary per CACAO.
        
        Returns:
            Tuple of (workflow dict, start_step_id)
        """
        workflow = {}
        
        # Pre-generate all step IDs upfront to ensure consistent linking
        start_step_id = generate_step_id(StepType.START)
        end_step_id = generate_step_id(StepType.END)
        error_handler_id = generate_step_id(StepType.ACTION)
        
        # Pre-generate action step IDs for all techniques
        action_step_ids = [generate_step_id(StepType.ACTION) for _ in defensive_techniques]
        
        # Start step - points to first action or end if no actions
        first_action_id = action_step_ids[0] if action_step_ids else end_step_id
        workflow[start_step_id] = {
            "type": StepType.START.value,
            "name": "Start Mitigation Workflow",
            "description": "Initialize automated mitigation response",
            "on_completion": first_action_id
        }
        
        # Action steps for each defensive technique
        for idx, technique in enumerate(defensive_techniques):
            step_id = action_step_ids[idx]
            
            # Determine next step - chain to next action or end
            if idx < len(defensive_techniques) - 1:
                next_step_id = action_step_ids[idx + 1]
            else:
                next_step_id = end_step_id
            
            # Create commands for this technique
            commands = self._create_commands_for_technique(technique)
            
            # Create step variables for this action
            step_variables = {
                "__step_technique_id__": Variable(
                    type=VariableType.STRING,
                    value=technique.get("technique_id"),
                    constant=True
                ),
                "__step_category__": Variable(
                    type=VariableType.STRING,
                    value=technique.get("category"),
                    constant=True
                )
            }
            
            workflow[step_id] = {
                "type": StepType.ACTION.value,
                "name": technique.get("name", "Defensive Action"),
                "description": technique.get("description", 
                    f"Execute {technique.get('technique_id')} defensive technique"),
                "agent": agent_id,
                "targets": [target_id],
                "commands": [cmd.model_dump(mode='json', exclude_none=True) for cmd in commands],
                "timeout": self.default_timeout,
                "step_variables": {k: v.model_dump(mode='json', exclude_none=True) 
                                   for k, v in step_variables.items()},
                "in_args": ["__target_agents__", "__source_ip__", "__target_user__",
                           "__container_name__", "__db_type__", "__execution_mode__"],
                "out_args": ["__step_result__", "__step_status__"],
                "on_success": next_step_id,
                "on_failure": error_handler_id
            }
        
        # Error handler step
        workflow[error_handler_id] = {
            "type": StepType.ACTION.value,
            "name": "Error Handler",
            "description": "Handle execution errors and notify SOC team",
            "agent": agent_id,
            "targets": [target_id],
            "commands": [{
                "type": CommandType.MANUAL.value,
                "command": "Review execution failure and escalate to SOC team if needed",
                "description": "Manual review required for failed mitigation step"
            }],
            "on_completion": end_step_id
        }
        
        # End step
        workflow[end_step_id] = {
            "type": StepType.END.value,
            "name": "Complete Mitigation",
            "description": "Mitigation workflow completed successfully"
        }
        
        return workflow, start_step_id


    def _create_commands_for_technique(self, technique: Dict[str, str]) -> List[Command]:
        """
        Create CACAO commands for a D3FEND technique.
        
        Uses technique-specific mapping first, then category fallback.
        """
        technique_id = technique.get("technique_id")
        technique_name = technique.get("name")
        category = technique.get("category", "harden")
        
        if not technique_id:
            raise ValueError(f"Technique missing 'technique_id': {technique}")
        
        # Look up mapping
        wazuh_mapping = self._technique_commands.get(technique_id)
        lookup_source = "technique"
        
        if wazuh_mapping is None:
            wazuh_mapping = self._category_commands.get(category) or self._category_commands.get(category.capitalize())
            lookup_source = "category"
        
        if wazuh_mapping is None:
            raise ValueError(
                f"No Wazuh command mapping for technique '{technique_id}' "
                f"or category '{category}'"
            )
        
        # Build command
        command_name = wazuh_mapping.get("command") or wazuh_mapping.get("default_command")
        is_custom = wazuh_mapping.get("custom", False)
        api_endpoint = wazuh_mapping.get("api_endpoint", "/active-response")
        description = wazuh_mapping.get("description", "")
        
        # Build request body with variable references
        alert_data = {
            "srcip": variable_reference("source_ip"),
            "dstuser": variable_reference("target_user")
        }
        # Merge any technique-specific alert data fields (e.g. container_name for D3-SR)
        for key, var_name in wazuh_mapping.get("custom_alert_data", {}).items():
            alert_data[key] = variable_reference(var_name)

        request_body = {
            "command": command_name,
            "custom": is_custom,
            "arguments": [],
            "alert": {
                "data": alert_data,
                "rule": {
                    "description": f"{category} action for {technique_id}: {technique_name}"
                }
            }
        }
        
        return [
            Command(
                type=CommandType.HTTP_API,
                command=f"PUT {self.wazuh_config['manager_url']}{api_endpoint}"
                        f"?agents_list={variable_reference('target_agents')}",
                description=f"{description} — {technique_id} ({technique_name}) [{lookup_source}]",
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {variable_reference('wazuh_api_token')}"
                },
                content=json.dumps(request_body, indent=2)
            )
        ]
    
    def export_playbook(self, playbook: CACAOPlaybook, filepath: str) -> None:
        """Export playbook to JSON file."""
        with open(filepath, 'w') as f:
            json.dump(playbook.model_dump(mode='json', exclude_none=True), f, indent=2)
        logger.info(f"Playbook exported to {filepath}")
    
    @staticmethod
    def validate_playbook(playbook_json: Dict) -> Dict[str, Any]:
        """
        Validate a CACAO playbook JSON structure.
        
        Returns:
            Dictionary with validation results
        """
        errors = []
        warnings = []
        
        # Check required fields
        required_fields = [
            "type", "spec_version", "id", "name", "playbook_types",
            "created_by", "created", "modified", "workflow_start", "workflow"
        ]
        
        for field in required_fields:
            if field not in playbook_json:
                errors.append(f"Missing required field: {field}")
        
        # Validate spec_version
        if playbook_json.get("spec_version") != CACAO_SPEC_VERSION:
            warnings.append(
                f"spec_version should be '{CACAO_SPEC_VERSION}', "
                f"got '{playbook_json.get('spec_version')}'"
            )
        
        # Validate workflow_start references exist
        workflow = playbook_json.get("workflow", {})
        workflow_start = playbook_json.get("workflow_start")
        if workflow_start and workflow_start not in workflow:
            errors.append(f"workflow_start '{workflow_start}' not found in workflow")
        
        # Validate action steps have required agent
        for step_id, step in workflow.items():
            if step.get("type") == "action":
                if "agent" not in step:
                    errors.append(f"Action step '{step_id}' missing required 'agent' property")
                if "commands" not in step:
                    errors.append(f"Action step '{step_id}' missing required 'commands' property")
        
        # Try full Pydantic validation
        try:
            playbook = CACAOPlaybook(**playbook_json)
            return {
                "valid": len(errors) == 0,
                "playbook_id": playbook.id,
                "errors": errors,
                "warnings": warnings
            }
        except Exception as e:
            errors.append(f"Pydantic validation error: {str(e)}")
            return {
                "valid": False,
                "playbook_id": playbook_json.get("id"),
                "errors": errors,
                "warnings": warnings
            }


# ============================================================================
# EXAMPLE USAGE
# ============================================================================

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    
    manager_url = os.getenv("WAZUH_MANAGER_URL")
    commands_config = os.getenv("WAZUH_COMMANDS_CONFIG")
    
    if not manager_url:
        print("ERROR: Set WAZUH_MANAGER_URL (e.g., https://wazuh.manager:55000)")
        exit(1)
    if not commands_config:
        print("ERROR: Set WAZUH_COMMANDS_CONFIG (e.g., /app/data/wazuh_commands.json)")
        exit(1)
    
    # Sample D3FEND techniques
    techniques = [
        {
            "technique_id": "D3-NI",
            "name": "Network Isolation",
            "description": "Isolate suspicious host from network",
            "category": "Isolate"
        },
        {
            "technique_id": "D3-SBAN",
            "name": "Account Blocking",
            "description": "Disable compromised user account",
            "category": "Evict"
        }
    ]
    
    # Create formatter
    formatter = CACAOFormatter(
        wazuh_config={"manager_url": manager_url},
        commands_config_path=commands_config
    )
    
    # Generate playbook
    playbook = formatter.create_playbook("T1059.001", techniques)
    
    # Export
    formatter.export_playbook(playbook, "sample_cacao_playbook.json")
    
    print(f"\n✓ Created CACAO v2.0 playbook: {playbook.name}")
    print(f"  ID: {playbook.id}")
    print(f"  Agents: {list(playbook.agent_definitions.keys())}")
    print(f"  Targets: {list(playbook.target_definitions.keys())}")
    print(f"  Variables: {list(playbook.playbook_variables.keys())}")
    print(f"  Workflow steps: {len(playbook.workflow)}")
