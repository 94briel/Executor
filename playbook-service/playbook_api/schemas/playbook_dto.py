from typing import List, Dict, Optional, Any, Union
from pydantic import BaseModel, Field

class D3FENDActionInstance(BaseModel):
    """A single JSON-LD NamedIndividual of a D3FEND mitigation class."""
    type_: str = Field(..., alias="@type", description="D3FEND OWL class URI (compact or full)")
    id_: Optional[str] = Field(default=None, alias="@id", description="Instance identifier")
    label: Optional[str] = Field(default=None, alias="rdfs:label")
    description: Optional[str] = Field(default=None, alias="rdfs:comment")

    model_config = {"populate_by_name": True, "extra": "allow"}

class D3FENDJSONLDDocument(BaseModel):
    """JSON-LD document carrying a @graph of D3FEND mitigation action instances."""
    context: Optional[Any] = Field(default=None, alias="@context")
    graph: List[Dict[str, Any]] = Field(..., alias="@graph", min_length=1)

    model_config = {"populate_by_name": True, "extra": "allow"}

class PlaybookVariableInput(BaseModel):
    """Variable to inject into the playbook."""
    name: str = Field(..., description="Variable name (without underscores)")
    value: str = Field(..., description="Variable value")
    var_type: str = Field(default="string", description="Variable type: string, ipv4-addr, integer, etc.")

class PlaybookGenerationRequest(BaseModel):
    """
    Request to generate a CACAO playbook from a JSON-LD set of D3FEND mitigation
    action instances.

    ``defenses`` accepts either a full JSON-LD document with ``@context``/``@graph``
    or a bare list of NamedIndividual dicts (each with at least ``@type``).
    """
    defenses: Union[D3FENDJSONLDDocument, List[D3FENDActionInstance], Dict[str, Any], List[Dict[str, Any]]] = Field(
        ...,
        description="JSON-LD document or list of D3FEND mitigation action instances",
    )
    severity: float = Field(ge=0, le=100, default=50.0, description="Severity score 0-100")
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
    severity: Optional[int] = None
