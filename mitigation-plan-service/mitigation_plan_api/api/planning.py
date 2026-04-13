import logging
from fastapi import APIRouter, Depends, Query

from mitigation_plan_api.core.dependencies import verify_api_key, get_planner
from mitigation_plan_api.schemas.mitigation_plan_dto import (
    MitigationPlanRequest,
    MitigationPlanResponse,
    DefenseTechnique,
    PlaybookReadyDefense,
    get_cvss_severity,
)

logger = logging.getLogger(__name__)

router = APIRouter()


@router.get("/defenses/{attack_id}", tags=["Planning"])
async def get_defenses_for_attack(
    attack_id: str,
    severity: float = Query(7.0, ge=0, le=10),
    api_key: str = Depends(verify_api_key),
):
    planner = get_planner()
    defenses = planner.select_defenses(
        attack_id=attack_id,
        severity=severity,
        max_defenses=25,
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

    plan = planner.generate_plan(
        attack_id=req.attack_id,
        severity=req.severity,
        auto_execute=req.auto_execute,
        max_defenses=req.max_defenses,
        excluded_categories=req.excluded_categories or [],
    )

    techniques = [
        DefenseTechnique(
            technique_id=d["technique_id"],
            name=d["name"],
            category=d["category"],
            effectiveness=d.get("effectiveness", 70),
            priority=d.get("priority", 5),
            requires_approval=d.get("requires_approval", False),
            score=d.get("score"),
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
        severity_level=plan["severity_level"],
        defenses=techniques,
        playbook_ready_defenses=playbook_ready,
    )
