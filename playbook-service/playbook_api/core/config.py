import os

# Default API key
DEFAULT_API_KEY = os.getenv("API_KEY", "demo-key")

def require_env(var_name: str, description: str) -> str:
    """Require an environment variable — raise immediately if missing."""
    value = os.getenv(var_name)
    if not value:
        raise EnvironmentError(
            f"Required environment variable '{var_name}' is not set. "
            f"Description: {description}. "
            f"Set this variable in your docker-compose.yml or .env file before starting the service."
        )
    return value
