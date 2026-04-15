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
    
    async def generate_playbook(self, name: str, description: str, severity: int, priority: int, defenses: list) -> Optional[Dict[str, Any]]:
        """Call POST /api/v1/playbooks/generate to create a CACAO playbook in realtime."""
        payload = {
            "name": name,
            "description": description,
            "severity": severity,
            "priority": priority,
            "defenses": defenses,
        }
        async with httpx.AsyncClient(timeout=60.0) as client:
            try:
                response = await client.post(
                    f"{self.base_url}/api/v1/playbooks/generate",
                    json=payload,
                    headers={"X-API-Key": self.api_key},
                )
                if response.status_code == 200:
                    return response.json()
                else:
                    logger.error(f"Failed to generate playbook: {response.status_code} {response.text}")
                    return None
            except Exception as e:
                logger.error(f"Error generating playbook: {e}")
                return None

    async def health_check(self) -> bool:
        """Check if Playbook Service is available."""
        async with httpx.AsyncClient(timeout=10.0) as client:
            try:
                response = await client.get(f"{self.base_url}/health")
                return response.status_code == 200
            except:
                return False


class MitigationPlanClient:
    """Client to call the Mitigation Plan Service for D3FEND reasoning."""

    def __init__(self, base_url: str, api_key: str):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key

    async def get_plan(self, attack_id: str, rule_level: int, max_defenses: int = 10) -> Optional[Dict[str, Any]]:
        """Call POST /api/v1/plan on Mitigation Plan Service."""
        payload = {
            "attack_id": attack_id,
            "rule_level": rule_level,
            "max_defenses": max_defenses,
            "auto_execute": True,
        }
        async with httpx.AsyncClient(timeout=60.0) as client:
            try:
                response = await client.post(
                    f"{self.base_url}/api/v1/plan",
                    json=payload,
                    headers={"X-API-Key": self.api_key},
                )
                if response.status_code == 200:
                    return response.json()
                else:
                    logger.error(f"Failed to get mitigation plan: {response.status_code} {response.text}")
                    return None
            except Exception as e:
                logger.error(f"Error calling Mitigation Plan Service: {e}")
                return None

    async def health_check(self) -> bool:
        """Check if Mitigation Plan Service is available."""
        async with httpx.AsyncClient(timeout=10.0) as client:
            try:
                response = await client.get(f"{self.base_url}/health")
                return response.status_code == 200
            except:
                return False
