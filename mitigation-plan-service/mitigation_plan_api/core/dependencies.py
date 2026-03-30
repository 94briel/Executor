from fastapi import Header, HTTPException

from mitigation_plan_api.core.config import DEFAULT_API_KEY

_planner = None


async def verify_api_key(
    x_api_key: str = Header(default="demo-key", alias="X-API-Key")
) -> str:
    if x_api_key != DEFAULT_API_KEY:
        raise HTTPException(status_code=403, detail="Invalid API key")
    return x_api_key


def get_planner():
    if _planner is None:
        raise RuntimeError("Planner not initialized. Service may still be starting.")
    return _planner


def set_planner(planner):
    global _planner
    _planner = planner
