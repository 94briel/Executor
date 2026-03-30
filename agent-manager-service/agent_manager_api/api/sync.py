"""
Sync & Provisioning API

Endpoints used by the endpoint sidecar (ancile-capability-sync) to detect
capability changes and download AR script bundles.
"""

import io
import hashlib
import tarfile
import logging
from pathlib import Path
from fastapi import APIRouter, HTTPException, Depends
from fastapi.responses import StreamingResponse
from agent_manager_api.core.dependencies import verify_api_key
from agent_manager_api.core.config import AR_SCRIPTS_DIR
from agent_manager_api.services.wazuh_config_manager import agent_inventory
from agent_manager_api.schemas.agent_manager_dto import AgentSyncResponse

logger = logging.getLogger(__name__)

router = APIRouter()


def _capabilities_hash(capabilities: list) -> str:
    """Deterministic SHA-256 hash of a sorted capability list."""
    canonical = ",".join(sorted(capabilities))
    return hashlib.sha256(canonical.encode()).hexdigest()


@router.get(
    "/agents/{agent_name}/sync",
    tags=["Sync"],
    response_model=AgentSyncResponse,
)
async def get_agent_sync(
    agent_name: str,
    api_key: str = Depends(verify_api_key),
):
    """
    Lightweight polling endpoint for the capability-sync sidecar.

    Returns the agent's current capabilities and a SHA-256 hash.
    The sidecar stores the last-seen hash locally and only downloads
    scripts when the hash changes.
    """
    record = agent_inventory.get_agent(agent_name)
    if not record:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_name}' not found")

    capabilities = record.get("capabilities", [])
    return AgentSyncResponse(
        agent_name=agent_name,
        capabilities=capabilities,
        capabilities_hash=_capabilities_hash(capabilities),
    )


@router.get(
    "/agents/{agent_name}/scripts",
    tags=["Sync"],
)
async def download_agent_scripts(
    agent_name: str,
    api_key: str = Depends(verify_api_key),
):
    """
    Download a tar.gz bundle of AR scripts for this agent's capabilities.

    The Agent Manager looks for scripts in AR_SCRIPTS_DIR (default
    ``/app/ar-scripts/``).  For each capability assigned to the agent it
    checks for a matching file or directory:

    * ``/app/ar-scripts/<capability_name>``  (single executable)
    * ``/app/ar-scripts/<capability_name>/`` (directory — all files included)

    Files that don't exist on disk are silently skipped (they may be
    Wazuh built-ins that ship with the agent package).

    The sidecar extracts the bundle into
    ``/var/ossec/active-response/bin/`` on the endpoint.
    """
    record = agent_inventory.get_agent(agent_name)
    if not record:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_name}' not found")

    capabilities = record.get("capabilities", [])
    scripts_dir = Path(AR_SCRIPTS_DIR)

    buf = io.BytesIO()
    files_packed = 0

    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for cap in capabilities:
            cap_path = scripts_dir / cap

            if cap_path.is_file():
                tar.add(str(cap_path), arcname=cap_path.name)
                files_packed += 1
            elif cap_path.is_dir():
                for child in cap_path.iterdir():
                    if child.is_file():
                        tar.add(str(child), arcname=child.name)
                        files_packed += 1

    if files_packed == 0:
        raise HTTPException(
            status_code=404,
            detail=(
                f"No custom scripts found for agent '{agent_name}' capabilities "
                f"{capabilities}. Built-in Wazuh AR scripts ship with the agent "
                f"package and do not need to be downloaded."
            ),
        )

    buf.seek(0)
    logger.info(f"Serving {files_packed} script(s) for agent '{agent_name}'")

    return StreamingResponse(
        buf,
        media_type="application/gzip",
        headers={
            "Content-Disposition": f"attachment; filename={agent_name}-scripts.tar.gz"
        },
    )
