import uuid
from fastapi import APIRouter, Depends, Query

from mitigation_plan_api.core.dependencies import verify_api_key, get_planner
from mitigation_plan_api.schemas.mitigation_plan_dto import (
    AlertEvidenceRequest,
    MitigationPlanRequest,
    MitigationPlanResponse,
    ThreatAssessmentResponse,
    DefenseTechnique,
    PlaybookReadyDefense,
    get_cvss_severity,
)
from mitigation_plan_api.services.problog_engine import AlertEvidence

router = APIRouter()


@router.post("/assess", response_model=ThreatAssessmentResponse, tags=["Planning"])
async def assess_threat(
    attack_id: str = Query(...),
    evidence: AlertEvidenceRequest = None,
    api_key: str = Depends(verify_api_key),
):
    if evidence is None:
        evidence = AlertEvidenceRequest(
            alert_id=f"alert_{uuid.uuid4().hex[:8]}",
        )

    planner = get_planner()
    result = planner.assess_threat(
        alert_id=evidence.alert_id,
        attack_id=attack_id,
        detection_confidence=evidence.detection_confidence,
        correlated_alert_count=evidence.correlated_alert_count,
        asset_criticality=evidence.asset_criticality,
    )

    if result.assessment == "likely_real":
        recommendation = "Proceed with defense"
    elif result.assessment == "uncertain":
        recommendation = "Investigate further"
    else:
        recommendation = "Likely false positive"

    return ThreatAssessmentResponse(
        alert_id=evidence.alert_id,
        attack_id=attack_id,
        threat_probability=result.threat_probability,
        assessment=result.assessment,
        recommendation=recommendation,
        contributing_factors=result.contributing_factors,
    )


@router.get("/defenses/{attack_id}", tags=["Planning"])
async def get_defenses_for_attack(
    attack_id: str,
    severity: float = Query(7.0, ge=0, le=10),
    threshold: float = Query(0.5, ge=0, le=1),
    api_key: str = Depends(verify_api_key),
):
    planner = get_planner()
    defenses = planner.select_defenses(
        attack_id=attack_id,
        severity=severity,
        max_defenses=25,
        probability_threshold=threshold,
    )
    info = planner.get_attack_info(attack_id)
    return {
        "attack_id": attack_id,
        "attack_name": info["name"],
        "severity": severity,
        "severity_level": get_cvss_severity(severity).value,
        "defenses": defenses,
        "total": len(defenses),
    }


@router.post("/plan", response_model=MitigationPlanResponse, tags=["Planning"])
async def create_plan(
    req: MitigationPlanRequest,
    api_key: str = Depends(verify_api_key),
):
    planner = get_planner()

    evidence = None
    if req.evidence:
        evidence = AlertEvidence(
            alert_id=req.evidence.alert_id,
            attack_id=req.attack_id,
            detection_confidence=req.evidence.detection_confidence,
            correlated_alert_count=req.evidence.correlated_alert_count,
            asset_criticality=req.evidence.asset_criticality,
        )

    plan = planner.generate_plan(
        attack_id=req.attack_id,
        severity=req.severity,
        auto_execute=req.auto_execute,
        max_defenses=req.max_defenses,
        excluded_categories=req.excluded_categories or [],
        evidence=evidence,
        probability_threshold=req.probability_threshold,
    )

    # Convert raw dicts to response models
    threat_resp = None
    if plan.get("threat_assessment"):
        ta = plan["threat_assessment"]
        threat_resp = ThreatAssessmentResponse(
            alert_id=ta["alert_id"],
            attack_id=ta["attack_id"],
            threat_probability=ta["threat_probability"],
            assessment=ta["assessment"],
            recommendation=ta.get("recommendation", "See defenses"),
        )

    techniques = [
        DefenseTechnique(
            technique_id=d["technique_id"],
            name=d["name"],
            category=d["category"],
            effectiveness=d.get("effectiveness", 70),
            priority=d.get("priority", 5),
            requires_approval=d.get("requires_approval", False),
            probability=d.get("probability"),
        )
        for d in plan["defenses"]
    ]

    playbook_ready = [
        PlaybookReadyDefense(
            technique_id=d["technique_id"],
            name=d["name"],
            category=d["category"],
            description=d.get("description"),
        )
        for d in plan["playbook_ready_defenses"]
    ]

    return MitigationPlanResponse(
        id=plan["id"],
        name=plan["name"],
        created=plan["created"],
        modified=plan["modified"],
        playbook_types=plan["playbook_types"],
        created_by=plan["created_by"],
        severity=plan["severity"],
        threat_assessment=threat_resp,
        defenses=techniques,
        playbook_ready_defenses=playbook_ready,
    )
