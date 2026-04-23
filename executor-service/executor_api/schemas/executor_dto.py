from enum import Enum
from typing import Optional, Dict, Any, List
from pydantic import BaseModel, Field

class ExecutionStatus(str, Enum):
    QUEUED = "queued"
    BLOCKED = "blocked"
    RUNNING = "running"
    SUCCESS = "success"
    FAILED = "failed"
    CANCELLED = "cancelled"

class ExecutionRequest(BaseModel):
    """Request to execute a CACAO playbook. Supply either playbook_id or the full playbook object."""
    playbook_id: Optional[str] = Field(default=None, description="ID of a playbook already stored in the Playbook Service")
    playbook: Optional[Dict[str, Any]] = Field(default=None, description="Full CACAO v2 playbook (use instead of playbook_id)")
    affected_agents: List[str] = Field(..., description="Target agent names (e.g. wazuh-agent1)")
    context: Dict[str, Any] = Field(
        default_factory=dict,
        description="Runtime context for CACAO variable resolution (e.g. client_ip, target_user)",
    )

class DirectExecutionRequest(BaseModel):
    """Request to execute a command directly without a playbook."""
    command: str = Field(..., description="Wazuh active response command")
    agents: List[str] = Field(..., description="Target agent names (e.g. wazuh-agent1)")
    arguments: List[str] = Field(default=[], description="Command arguments")
    alert_data: Optional[Dict[str, Any]] = Field(default={}, description="Alert data for the command")
    custom: bool = Field(default=False, description="Whether this is a custom script")

class ExecutionResponse(BaseModel):
    execution_id: str
    status: str
    message: str
    playbook_id: str
    playbook_name: Optional[str] = None
    created_at: str

class ExecutionStatusResponse(BaseModel):
    execution_id: str
    status: str
    playbook_id: str
    playbook_name: str
    start_time: str
    end_time: Optional[str] = None
    duration: Optional[float] = None
    steps_completed: int
    steps_total: int
    current_step: Optional[str] = None
    results: Dict[str, Any]


