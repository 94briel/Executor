from fastapi import APIRouter, Depends

from mitigation_plan_api.core.dependencies import verify_api_key, get_planner

router = APIRouter()


@router.get("/ontology/stats", tags=["Ontology"])
async def get_stats(api_key: str = Depends(verify_api_key)):
    planner = get_planner()
    return planner.get_ontology_stats()


@router.post("/ontology/reload", tags=["Ontology"])
async def reload_ontology(api_key: str = Depends(verify_api_key)):
    planner = get_planner()
    stats = planner.reload_ontology()
    return {"message": "Ontology reloaded", "stats": stats}


@router.get("/defenses", tags=["Ontology"])
async def list_defenses(api_key: str = Depends(verify_api_key)):
    planner = get_planner()
    defenses = planner.ontology_manager.get_all_defenses()
    return {
        "total": len(defenses),
        "defenses": list(defenses.values()),
    }


@router.get("/attacks", tags=["Ontology"])
async def list_attacks(api_key: str = Depends(verify_api_key)):
    planner = get_planner()
    attacks = planner.ontology_manager.get_all_attacks()
    return {
        "total": len(attacks),
        "attacks": list(attacks.values()),
    }


@router.get("/mappings", tags=["Ontology"])
async def get_mappings(api_key: str = Depends(verify_api_key)):
    planner = get_planner()
    mappings = planner.ontology_manager.get_all_mappings()
    by_attack = {}
    for d, a in mappings:
        by_attack.setdefault(a, []).append(d)
    return {
        "total": len(mappings),
        "attacks_covered": len(by_attack),
        "by_attack": by_attack,
    }


@router.get("/mappings/attacks", tags=["Ontology"])
async def list_attacks_with_mappings(api_key: str = Depends(verify_api_key)):
    planner = get_planner()
    mappings = planner.ontology_manager.get_all_mappings()
    attacks = sorted(set(a for _, a in mappings))
    return {
        "total": len(attacks),
        "attacks": attacks[:100],
        "sample": [{"defense": d, "attack": a} for d, a in list(mappings)[:10]],
    }
