from fastapi import Header
from agent_manager_api.core.config import (
    DEFAULT_API_KEY, DEFAULT_ELEVATED_KEY,
    WAZUH_MANAGER_URL, WAZUH_API_USER, WAZUH_API_PASSWORD, WAZUH_VERIFY_SSL
)
from agent_manager_api.services.wazuh_config_manager import WazuhConfigManager, WazuhConfig

wazuh_config = WazuhConfig(
    manager_url=WAZUH_MANAGER_URL,
    username=WAZUH_API_USER,
    password=WAZUH_API_PASSWORD,
    verify_ssl=WAZUH_VERIFY_SSL,
    timeout=30,
    retry_attempts=3
)

_config_manager = None


async def verify_api_key(x_api_key: str = Header(default=DEFAULT_API_KEY, alias="X-API-Key")) -> str:
    return x_api_key or DEFAULT_API_KEY


async def verify_elevated_api_key(x_api_key: str = Header(default=DEFAULT_ELEVATED_KEY, alias="X-API-Key")) -> str:
    return x_api_key or DEFAULT_ELEVATED_KEY


async def get_wazuh_config_manager() -> WazuhConfigManager:
    global _config_manager
    if _config_manager is None:
        _config_manager = WazuhConfigManager(config=wazuh_config)
    return _config_manager


def set_wazuh_config_manager(manager: WazuhConfigManager):
    global _config_manager
    _config_manager = manager
