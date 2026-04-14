import logging
import httpx
from typing import Optional, Dict, Any

logger = logging.getLogger(__name__)


class AgentManagerClient:
    """Client to fetch agent mappings from Agent Manager Service."""

    def __init__(self, base_url: str, api_key: str):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key

    async def get_agent_mappings(self) -> Optional[Dict[str, Any]]:
        """Fetch agent mappings in the legacy agent_mappings.json format."""
        async with httpx.AsyncClient(timeout=30.0) as client:
            try:
                response = await client.get(
                    f"{self.base_url}/api/v1/agent-mappings",
                    headers={"X-API-Key": self.api_key}
                )

                if response.status_code == 200:
                    return response.json()
                else:
                    logger.error(f"Failed to fetch agent mappings: {response.status_code}")
                    return None

            except Exception as e:
                logger.error(f"Error fetching agent mappings from service: {e}")
                return None

    async def health_check(self) -> bool:
        """Check if Agent Manager Service is available."""
        async with httpx.AsyncClient(timeout=10.0) as client:
            try:
                response = await client.get(f"{self.base_url}/health")
                return response.status_code == 200
            except Exception:
                return False


class PlaybookServiceClient:
    """Client to fetch playbooks from Playbook Service."""
    
    def __init__(self, base_url: str, api_key: str):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
    
    async def get_playbook(self, playbook_id: str) -> Optional[Dict[str, Any]]:
        """Fetch a playbook from the Playbook Service."""
        async with httpx.AsyncClient(timeout=30.0) as client:
            try:
                response = await client.get(
                    f"{self.base_url}/api/v1/playbooks/{playbook_id}",
                    headers={"X-API-Key": self.api_key}
                )
                
                if response.status_code == 200:
                    return response.json()
                elif response.status_code == 404:
                    logger.warning(f"Playbook {playbook_id} not found in Playbook Service")
                    return None
                else:
                    logger.error(f"Failed to fetch playbook: {response.status_code}")
                    return None
                    
            except Exception as e:
                logger.error(f"Error fetching playbook from service: {e}")
                return None
    
    async def health_check(self) -> bool:
        """Check if Playbook Service is available."""
        async with httpx.AsyncClient(timeout=10.0) as client:
            try:
                response = await client.get(f"{self.base_url}/health")
                return response.status_code == 200
            except:
                return False
