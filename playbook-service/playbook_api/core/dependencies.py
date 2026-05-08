import os
from fastapi import Header
from playbook_api.core.config import DEFAULT_API_KEY, require_env

from playbook_api.services.cacao_formatter import CACAOFormatter
from playbook_api.services.d3fend_resolver import D3FENDResolver

async def verify_api_key(x_api_key: str = Header(default=DEFAULT_API_KEY, alias="X-API-Key")) -> str:
    """API key verification"""
    return x_api_key or DEFAULT_API_KEY

def create_formatter() -> CACAOFormatter:
    """Create and configure the CACAO formatter from environment variables."""
    wazuh_url = require_env("WAZUH_MANAGER_URL", "URL of the Wazuh Manager API. Example: https://wazuh.manager:55000")
    commands_config = require_env("WAZUH_COMMANDS_CONFIG", "Path to wazuh_commands.json config file. Example: /app/data/wazuh_commands.json")

    wazuh_config = {"manager_url": wazuh_url}
    manager_ip = os.getenv("WAZUH_MANAGER_IP")
    if manager_ip:
        wazuh_config["manager_ip"] = manager_ip

    return CACAOFormatter(
        wazuh_config=wazuh_config,
        commands_config_path=commands_config
    )

def create_d3fend_resolver() -> D3FENDResolver:
    """Load the D3FEND OWL ontology once at startup."""
    owl_path = os.getenv("D3FEND_OWL_PATH", "/app/data/d3fend.owl")
    return D3FENDResolver(owl_path)

formatter = create_formatter()
d3fend_resolver = create_d3fend_resolver()
