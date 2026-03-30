import os


def _require_env(var_name: str, description: str) -> str:
    value = os.getenv(var_name)
    if not value:
        raise EnvironmentError(
            f"Required environment variable '{var_name}' is not set. "
            f"Description: {description}."
        )
    return value


WAZUH_MANAGER_URL = _require_env("WAZUH_MANAGER_URL", "URL of the Wazuh Manager API")
WAZUH_API_USER = _require_env("WAZUH_API_USER", "Wazuh API username")
WAZUH_API_PASSWORD = _require_env("WAZUH_API_PASSWORD", "Wazuh API password")
WAZUH_VERIFY_SSL = os.getenv("WAZUH_VERIFY_SSL", "false").lower() == "true"
WAZUH_COMMANDS_CONFIG = _require_env("WAZUH_COMMANDS_CONFIG", "Path to wazuh_commands.json config file")
TIER_DEFAULTS_CONFIG = _require_env("TIER_DEFAULTS_CONFIG", "Path to tier_defaults.json config file")

DEFAULT_API_KEY = os.getenv("API_KEY", "demo-key")
DEFAULT_ELEVATED_KEY = os.getenv("ELEVATED_API_KEYS", "demo-elevated-key")

# Directory where custom AR scripts are stored for download by endpoint sidecars.
# Scripts are organized as: AR_SCRIPTS_DIR/<capability_name> (file or directory).
AR_SCRIPTS_DIR = os.getenv("AR_SCRIPTS_DIR", "/app/ar-scripts")
