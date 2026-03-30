from typing import List, Dict, Optional, Any
from enum import Enum
from pydantic import BaseModel, Field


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


# ── Request Models ──────────────────────────────────────────────────────────

class AlertEvidenceRequest(BaseModel):
    alert_id: str
    detection_confidence: float = Field(0.5, ge=0.0, le=1.0)
    correlated_alert_count: int = Field(0, ge=0)
    rule_false_positive_rate: Optional[float] = Field(None, ge=0.0, le=1.0)
    asset_criticality: str = "medium"
    is_expected_time: bool = True
    baseline_deviation_score: float = Field(0.0, ge=0.0)


class MitigationPlanRequest(BaseModel):
    attack_id: str = Field(..., json_schema_extra={"example": "T1059"})
    severity: float = Field(..., ge=0.0, le=10.0, json_schema_extra={"example": 7.5})
    auto_execute: bool = False
    max_defenses: int = Field(5, ge=1, le=25)
    excluded_categories: List[str] = Field(default_factory=list)
    evidence: Optional[AlertEvidenceRequest] = None
    probability_threshold: float = Field(0.5, ge=0.0, le=1.0)


# ── Response Models ─────────────────────────────────────────────────────────

class ThreatAssessmentResponse(BaseModel):
    alert_id: str
    attack_id: str
    threat_probability: float
    assessment: str
    recommendation: str
    contributing_factors: Dict[str, Any] = {}


class DefenseTechnique(BaseModel):
    technique_id: str
    name: str
    description: Optional[str] = None
    category: str
    effectiveness: int = 70
    priority: int = 5
    requires_approval: bool = False
    source: str = "d3fend_ontology"
    probability: Optional[float] = Field(None, ge=0.0, le=1.0)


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
    threat_assessment: Optional[ThreatAssessmentResponse] = None
    defenses: List[DefenseTechnique]
    playbook_ready_defenses: List[PlaybookReadyDefense]


class OntologyStatsResponse(BaseModel):
    total_triples: int
    ontology_hash: Optional[str]
    last_loaded: Optional[str]
    defense_count: int
    attack_count: int
    mapping_count: int
