from typing import List, Dict, Optional, Any
from pydantic import BaseModel, Field

class DefenseTechniqueInput(BaseModel):
    technique_id: str
    name: str
    category: str = "Harden"
    description: Optional[str] = None

class PlaybookVariableInput(BaseModel):
    """Variable to inject into the playbook."""
    name: str = Field(..., description="Variable name (without underscores)")
    value: str = Field(..., description="Variable value")
    var_type: str = Field(default="string", description="Variable type: string, ipv4-addr, integer, etc.")

class PlaybookGenerationRequest(BaseModel):
    """Request to generate a new playbook from defenses."""
    defenses: List[DefenseTechniqueInput] = Field(..., description="Selected defenses")
    severity: float = Field(ge=0, le=100, default=50.0, description="Severity score 0-100")
    priority: float = Field(ge=0, le=100, default=50.0, description="Priority score 0-100")
    name: Optional[str] = Field(default=None, description="Custom playbook name")
    description: Optional[str] = Field(default=None)
    variables: Optional[List[PlaybookVariableInput]] = Field(default=[], description="Runtime variables")

class PlaybookValidationRequest(BaseModel):
    playbook: Dict[str, Any]

class PlaybookValidationResponse(BaseModel):
    valid: bool
    playbook_id: Optional[str] = None
    errors: List[str] = []
    warnings: List[str] = []

class PlaybookSummary(BaseModel):
    id: str
    name: str
    attack_id: Optional[str] = None
    created: str
    step_count: int

class PlaybookUpdateRequest(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    priority: Optional[int] = None
    severity: Optional[int] = None
