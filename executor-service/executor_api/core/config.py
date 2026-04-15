import os

def _require_env(var_name: str, description: str) -> str:
    value = os.getenv(var_name)
    if not value:
        raise EnvironmentError(
            f"Required environment variable '{var_name}' is not set. "
            f"Description: {description}."
        )
    return value

PLAYBOOK_SERVICE_URL = _require_env("PLAYBOOK_SERVICE_URL", "URL of the playbook service. Example: http://playbook:8002")
WAZUH_MANAGER_URL = _require_env("WAZUH_MANAGER_URL", "URL of the Wazuh Manager API")
WAZUH_API_USER = _require_env("WAZUH_API_USER", "Wazuh API username")
WAZUH_API_PASSWORD = _require_env("WAZUH_API_PASSWORD", "Wazuh API password")
WAZUH_VERIFY_SSL = os.getenv("WAZUH_VERIFY_SSL", "false").lower() == "true"
WAZUH_COMMANDS_CONFIG = _require_env("WAZUH_COMMANDS_CONFIG", "Path to wazuh_commands.json config file")
AGENT_MAPPINGS_CONFIG = os.getenv("AGENT_MAPPINGS_CONFIG", "/app/data/agent_mappings.json")
AGENT_MANAGER_URL = os.getenv("AGENT_MANAGER_URL", "")
MITIGATION_PLAN_URL = os.getenv("MITIGATION_PLAN_URL", "")

DEFAULT_API_KEY = os.getenv("API_KEY", "demo-key")
DEFAULT_ELEVATED_KEY = os.getenv("ELEVATED_API_KEYS", "demo-elevated-key")
