import logging
from datetime import datetime
from typing import Optional, List, Dict
from fastapi import APIRouter, HTTPException, Depends, Query

from playbook_api.schemas.playbook_dto import (
    PlaybookGenerationRequest,
    PlaybookValidationRequest,
    PlaybookValidationResponse,
    PlaybookSummary,
    PlaybookUpdateRequest
)
from playbook_api.core.storage import playbooks
from playbook_api.core.dependencies import verify_api_key, formatter, d3fend_resolver

from playbook_api.services.cacao_formatter import CACAOFormatter

logger = logging.getLogger(__name__)

router = APIRouter()

def _extract_attack_id(playbook: Dict) -> Optional[str]:
    """Extract attack ID from playbook labels."""
    labels = playbook.get("labels", [])
    for label in labels:
        if label.startswith("mitre-attack:"):
            return label.split(":")[-1]
    return None

@router.get("/playbooks", tags=["Playbooks"])
async def list_playbooks(
    attack_id: Optional[str] = Query(None, description="Filter by attack ID"),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    api_key: str = Depends(verify_api_key)
):
    """List all playbooks with optional filtering."""
    filtered = list(playbooks.values())
    
    if attack_id:
        filtered = [
            pb for pb in filtered
            if attack_id in str(pb.get("labels", []))
        ]
    
    filtered = sorted(
        filtered,
        key=lambda x: x.get("_metadata", {}).get("created_at", ""),
        reverse=True
    )
    
    total = len(filtered)
    filtered = filtered[offset:offset + limit]
    
    return {
        "total": total,
        "offset": offset,
        "limit": limit,
        "playbooks": [
            PlaybookSummary(
                id=pb.get("id", ""),
                name=pb.get("name", "Unknown"),
                attack_id=_extract_attack_id(pb),
                created=pb.get("created", pb.get("_metadata", {}).get("created_at", "")),
                step_count=len(pb.get("workflow", {}).get("steps", {}))
            ).model_dump()
            for pb in filtered
        ]
    }

@router.get("/playbooks/{playbook_id}", tags=["Playbooks"])
async def get_playbook(playbook_id: str, api_key: str = Depends(verify_api_key)):
    """Get a specific playbook by ID."""
    if playbook_id not in playbooks:
        raise HTTPException(status_code=404, detail=f"Playbook {playbook_id} not found")
    return playbooks[playbook_id]

@router.put("/playbooks/{playbook_id}", tags=["Playbooks"])
async def update_playbook(
    playbook_id: str,
    update: PlaybookUpdateRequest,
    api_key: str = Depends(verify_api_key)
):
    """Update playbook metadata."""
    if playbook_id not in playbooks:
        raise HTTPException(status_code=404, detail=f"Playbook {playbook_id} not found")
    
    pb = playbooks[playbook_id]
    
    if update.name is not None:
        pb["name"] = update.name
    if update.description is not None:
        pb["description"] = update.description
    if update.severity is not None:
        pb["severity"] = update.severity
    
    pb["_metadata"]["updated_at"] = datetime.utcnow().isoformat() + "Z"
    pb["_metadata"]["version"] = pb["_metadata"].get("version", 1) + 1
    pb["modified"] = datetime.utcnow().isoformat() + "Z"

    logger.info(f"Updated playbook: {playbook_id}")

    return {"message": "Playbook updated", "playbook_id": playbook_id}

@router.delete("/playbooks/{playbook_id}", tags=["Playbooks"])
async def delete_playbook(playbook_id: str, api_key: str = Depends(verify_api_key)):
    """Delete a playbook."""
    if playbook_id not in playbooks:
        raise HTTPException(status_code=404, detail=f"Playbook {playbook_id} not found")
    
    del playbooks[playbook_id]
    logger.info(f"Deleted playbook: {playbook_id}")

    return {"message": "Playbook deleted", "playbook_id": playbook_id}

@router.post("/playbooks/generate", tags=["Playbooks"])
async def generate_playbook(
    request: PlaybookGenerationRequest,
    api_key: str = Depends(verify_api_key)
):
    """
    Generate a CACAO playbook from a JSON-LD set of D3FEND mitigation action
    instances. Each instance must declare an ``@type`` corresponding to a
    D3FEND OWL class (e.g. ``d3f:NetworkIsolation``). The resolver maps every
    class URI to its canonical ``d3fend-id`` via the bundled ontology, so the
    downstream CACAO formatter remains agnostic of the input serialisation.
    """
    try:
        logger.info("Generating playbook from D3FEND JSON-LD payload")

        # request.defenses is parsed by pydantic into either a JSON-LD doc
        # (D3FENDJSONLDDocument) or a list of action instances. The resolver
        # accepts the raw dict/list form, so dump back to plain Python.
        if hasattr(request.defenses, "model_dump"):
            defenses_payload = request.defenses.model_dump(by_alias=True, exclude_none=True)
        elif isinstance(request.defenses, list):
            defenses_payload = [
                d.model_dump(by_alias=True, exclude_none=True) if hasattr(d, "model_dump") else d
                for d in request.defenses
            ]
        else:
            defenses_payload = request.defenses

        try:
            defenses = d3fend_resolver.resolve(defenses_payload)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        metadata = {
            "severity": request.severity,
            "name": request.name,
            "description": request.description
        }
        
        if request.variables:
            metadata["variables"] = [
                {
                    "name": v.name,
                    "value": v.value,
                    "type": v.var_type
                }
                for v in request.variables
            ]
        
        playbook = formatter.create_playbook(
            defensive_techniques=defenses,
            metadata=metadata
        )
        
        playbook_dict = playbook.model_dump(mode='json', exclude_none=True)
        playbook_dict["_metadata"] = {
            "created_at": datetime.utcnow().isoformat() + "Z",
            "updated_at": datetime.utcnow().isoformat() + "Z",
            "version": 1,
            "generated": True
        }
        
        playbooks[playbook.id] = playbook_dict
        logger.info(f"Generated playbook: {playbook.id}")

        return playbook_dict
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error generating playbook: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@router.post("/playbooks/validate", response_model=PlaybookValidationResponse, tags=["Validation"])
async def validate_playbook(
    request: PlaybookValidationRequest,
    api_key: str = Depends(verify_api_key)
):
    """Validate a CACAO playbook structure."""
    try:
        result = CACAOFormatter.validate_playbook(request.playbook)
        return PlaybookValidationResponse(
            valid=result["valid"],
            playbook_id=result.get("playbook_id"),
            errors=result.get("errors", []),
            warnings=result.get("warnings", [])
        )
    except Exception as e:
        return PlaybookValidationResponse(
            valid=False,
            errors=[str(e)],
            warnings=[]
        )
