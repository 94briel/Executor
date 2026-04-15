import os
from fastapi import Header, Depends
from executor_api.core.config import DEFAULT_API_KEY, DEFAULT_ELEVATED_KEY, PLAYBOOK_SERVICE_URL, WAZUH_MANAGER_URL, WAZUH_API_USER, WAZUH_API_PASSWORD, WAZUH_VERIFY_SSL, MITIGATION_PLAN_URL
from executor_api.core.clients import PlaybookServiceClient, MitigationPlanClient

from executor_api.services.wazuh_executor import WazuhExecutor, WazuhConfig

# Create Wazuh config
wazuh_config = WazuhConfig(
    manager_url=WAZUH_MANAGER_URL,
    username=WAZUH_API_USER,
    password=WAZUH_API_PASSWORD,
    verify_ssl=WAZUH_VERIFY_SSL,
    timeout=30,
    retry_attempts=3
)

wazuh_executor = None

async def verify_api_key(x_api_key: str = Header(default=DEFAULT_API_KEY, alias="X-API-Key")) -> str:
    return x_api_key or DEFAULT_API_KEY

async def verify_elevated_api_key(x_api_key: str = Header(default=DEFAULT_ELEVATED_KEY, alias="X-API-Key")) -> str:
    return x_api_key or DEFAULT_ELEVATED_KEY

def get_playbook_client(api_key: str = Depends(verify_api_key)) -> PlaybookServiceClient:
    return PlaybookServiceClient(PLAYBOOK_SERVICE_URL, api_key)

async def get_wazuh_executor() -> WazuhExecutor:
    global wazuh_executor
    if wazuh_executor is None:
        wazuh_executor = WazuhExecutor(config=wazuh_config)
    return wazuh_executor

def set_wazuh_executor(executor: WazuhExecutor):
    global wazuh_executor
    wazuh_executor = executor

def get_mitigation_plan_client(api_key: str = Depends(verify_api_key)) -> MitigationPlanClient:
    return MitigationPlanClient(MITIGATION_PLAN_URL, api_key)
