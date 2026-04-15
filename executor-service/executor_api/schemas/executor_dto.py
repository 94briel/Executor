import os
from enum import Enum
from typing import Optional, Dict, Any, List
from pydantic import BaseModel, Field

class ExecutionPriority(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

class ExecutionStatus(str, Enum):
    QUEUED = "queued"
    BLOCKED = "blocked"
    RUNNING = "running"
    SUCCESS = "success"
    FAILED = "failed"
    CANCELLED = "cancelled"

class ExecutionRequest(BaseModel):
    """Request to execute a playbook."""
    playbook_id: str = Field(..., description="Playbook ID from Playbook Service")
    affected_agents: List[str] = Field(..., description="Target agent names (e.g. wazuh-agent1)")
    priority: ExecutionPriority = Field(default=ExecutionPriority.MEDIUM)
    context: Optional[Dict[str, Any]] = Field(default={}, description="Additional runtime context")

class PipelineExecutionRequest(BaseModel):
    """Request to run the full ANCILE pipeline: D3FEND reasoning -> CACAO playbook generation -> execution."""
    attack_id: str = Field(..., description="MITRE ATT&CK technique ID (e.g. T1110.001)")
    rule_level: int = Field(..., description="Wazuh rule level (0-15)")
    affected_agents: List[str] = Field(..., description="Target agent names")
    priority: ExecutionPriority = Field(default=ExecutionPriority.HIGH)
    context: Optional[Dict[str, Any]] = Field(default={}, description="Runtime context (client_ip, etc.)")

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
