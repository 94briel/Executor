from typing import List, Optional
from enum import Enum
from pydantic import BaseModel, Field, model_validator


class CVSSSeverity(str, Enum):
    NONE = "None"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


def get_cvss_severity(score: float) -> CVSSSeverity:
    if score == 0.0:
        return CVSSSeverity.NONE
    if score < 4.0:
        return CVSSSeverity.LOW
    if score < 7.0:
        return CVSSSeverity.MEDIUM
    if score < 9.0:
        return CVSSSeverity.HIGH
    return CVSSSeverity.CRITICAL


def rule_level_to_severity(rule_level: int) -> float:
    """
    Map Wazuh rule level (0-15) to CVSS-like severity (0.0-10.0).

    Wazuh levels: https://documentation.wazuh.com/current/user-manual/ruleset/rules-classification.html
      0       — ignored
      1-3     — informational / low relevance
      4-5     — low-priority event
      6-7     — low-severity alert
      8-9     — medium-severity alert
      10-11   — high-severity alert
      12-13   — high-impact event
      14-15   — critical / attack in progress
    """
    if rule_level <= 0:
        return 0.0
    if rule_level <= 3:
        return 2.0
    if rule_level <= 5:
        return 4.0
    if rule_level <= 7:
        return 5.5
    if rule_level <= 9:
        return 7.0
    if rule_level <= 11:
        return 8.0
    if rule_level <= 13:
        return 9.0
    return 10.0


# ── Request Models ──────────────────────────────────────────────────────────

class MitigationPlanRequest(BaseModel):
    """
    Request to generate a mitigation plan.

    Severity can be provided directly (CVSS 0-10) or derived automatically
    from the Wazuh rule_level (0-15). If both are provided, the explicit
    severity takes precedence.
    """

    attack_id: str = Field(..., json_schema_extra={"example": "T1110"})
    severity: Optional[float] = Field(
        None, ge=0.0, le=10.0,
        description="CVSS severity (0-10). If omitted, derived from rule_level.",
    )
    rule_level: Optional[int] = Field(
        None, ge=0, le=15,
        description="Wazuh rule level (0-15). Used to derive severity if severity is not set.",
    )
    auto_execute: bool = False
    max_defenses: int = Field(5, ge=1, le=25)
    excluded_categories: List[str] = Field(default_factory=list)
    source_ip: Optional[str] = Field(
        None, description="Attacker source IP (passed to playbook variables)",
    )
    agent_name: Optional[str] = Field(
        None, description="Wazuh agent name where the alert fired",
    )

    @model_validator(mode="after")
    def derive_severity(self):
        if self.severity is None and self.rule_level is not None:
            self.severity = rule_level_to_severity(self.rule_level)
        elif self.severity is None:
            self.severity = 7.0  # default
        return self


# ── Response Models ─────────────────────────────────────────────────────────

class DefenseTechnique(BaseModel):
    technique_id: str
    name: str
    description: Optional[str] = None
    category: str
    effectiveness: int = 70
    priority: int = 5
    requires_approval: bool = False
    source: str = "d3fend_ontology"
    score: Optional[float] = Field(None, ge=0.0, le=1.0)


class PlaybookReadyDefense(BaseModel):
    technique_id: str
    name: str
    category: str = "Harden"
    description: Optional[str] = None


class MitigationPlanResponse(BaseModel):
    id: str
    name: str
    created: str
    modified: str
    playbook_types: List[str]
    created_by: str
    severity: float
    severity_level: str
    defenses: List[DefenseTechnique]
    playbook_ready_defenses: List[PlaybookReadyDefense]


class OntologyStatsResponse(BaseModel):
    total_triples: int
    ontology_hash: Optional[str]
    last_loaded: Optional[str]
    defense_count: int
    attack_count: int
    mapping_count: int
