#!/usr/bin/env python3
"""
Wazuh Executor Module

This module handles all communication with the Wazuh Manager API for:
- Executing CACAO playbooks
- Active Response command execution
"""

import os
import re
import json
import asyncio
import logging
from pathlib import Path
from typing import Dict, List, Optional, Any, Union
from enum import Enum
from datetime import datetime, timedelta
from dataclasses import dataclass, field
import uuid
import httpx

logger = logging.getLogger(__name__)

# DATA CLASSES

@dataclass
class WazuhConfig:
    """Wazuh Manager connection configuration."""
    manager_url: str
    username: str
    password: str
    verify_ssl: bool = False
    timeout: int = 30
    retry_attempts: int = 3
    retry_delay: float = 2.0
    token_refresh_margin: int = 300  # seconds before expiry to refresh


@dataclass
class ExecutionResult:
    """Result of a Wazuh command execution."""
    success: bool
    status: str
    message: str
    data: Dict[str, Any] = field(default_factory=dict)
    affected_agents: List[str] = field(default_factory=list)
    failed_agents: List[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat() + "Z")
    error: Optional[str] = None
    duration_ms: Optional[float] = None
    rollback_info: Optional[Dict[str, Any]] = None


@dataclass
class RollbackAction:
    """Tracks an executed action for potential rollback."""
    action_id: str
    execution_id: str
    command: str
    agents: List[str]
    alert_data: Dict[str, Any]
    custom: bool
    executed_at: str
    rolled_back: bool = False
    rolled_back_at: Optional[str] = None
    rollback_result: Optional[Dict[str, Any]] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "action_id": self.action_id,
            "execution_id": self.execution_id,
            "command": self.command,
            "agents": self.agents,
            "alert_data": self.alert_data,
            "custom": self.custom,
            "executed_at": self.executed_at,
            "rolled_back": self.rolled_back,
            "rolled_back_at": self.rolled_back_at,
            "rollback_result": self.rollback_result
        }


class ExecutionStatus(str, Enum):
    """Execution status values."""
    QUEUED = "queued"
    BLOCKED = "blocked"
    RUNNING = "running"
    SUCCESS = "success"
    FAILED = "failed"
    CANCELLED = "cancelled"
    SIMULATED = "simulated"
    SKIPPED = "skipped"
    MANUAL = "manual"
    ROLLED_BACK = "rolled_back"


# ============================================================================
# EXCEPTIONS
# ============================================================================

class WazuhAPIError(Exception):
    """Base exception for Wazuh API errors."""
    def __init__(self, message: str, status_code: int = None, response: dict = None):
        self.message = message
        self.status_code = status_code
        self.response = response or {}
        super().__init__(self.message)


class WazuhAuthenticationError(WazuhAPIError):
    """Authentication with Wazuh Manager failed."""
    pass


class WazuhConnectionError(WazuhAPIError):
    """Cannot connect to Wazuh Manager."""
    pass


class WazuhCommandNotFoundError(WazuhAPIError):
    """Command mapping not found in configuration."""
    pass


class WazuhAgentNotFoundError(WazuhAPIError):
    """Specified agent not found."""
    pass


class VariableResolutionError(Exception):
    """Failed to resolve a CACAO variable reference."""
    pass


# ROLLBACK MANAGER - WIP

class RollbackManager:
    """
    Manages tracking and execution of rollback actions.
    
    Wazuh Active Response commands support two modes:
    - Default: Applies the action (e.g., blocks IP)
    - Delete: Removes the action (e.g., unblocks IP)
    
    The delete mode is triggered by sending the same command with
    a timeout of 0 or by using the delete-specific command variant.
    """
    
    # Commands that support rollback and their rollback method
    ROLLBACK_COMMANDS = {
        "nginx-deny": {
            "reversible": True,
            "method": "timeout_zero",  # Send with timeout=0 to remove
            "description": "Removes `deny <ip>;` line from nginx blocklist and reloads nginx"
        },
        "host-deny": {
            "reversible": True,
            "method": "timeout_zero",
            "description": "Removes entry from /etc/hosts.deny"
        },
        "route-null": {
            "reversible": True,
            "method": "timeout_zero",
            "description": "Removes null route"
        },
        "disable-account": {
            "reversible": True,
            "method": "custom_script",
            "rollback_command": "enable-account",
            "description": "Re-enables the disabled account (requires custom script)"
        },
        "restart-wazuh": {
            "reversible": False,
            "description": "Agent restart cannot be undone"
        }
    }
    
    def __init__(self):
        self._actions: Dict[str, RollbackAction] = {}
        self._actions_by_execution: Dict[str, List[str]] = {}
    
    def track_action(
        self,
        execution_id: str,
        command: str,
        agents: List[str],
        alert_data: Dict[str, Any],
        custom: bool = False
    ) -> Optional[RollbackAction]:
        """
        Track an executed action for potential rollback.
        
        Returns:
            RollbackAction if the command is reversible, None otherwise
        """
        # Check if command is reversible
        cmd_info = self.ROLLBACK_COMMANDS.get(command)
        if not cmd_info or not cmd_info.get("reversible", False):
            logger.debug(f"Command '{command}' is not reversible, not tracking")
            return None
        
        action_id = f"action--{str(uuid.uuid4())}"
        
        action = RollbackAction(
            action_id=action_id,
            execution_id=execution_id,
            command=command,
            agents=agents,
            alert_data=alert_data,
            custom=custom,
            executed_at=datetime.utcnow().isoformat() + "Z"
        )
        
        self._actions[action_id] = action
        
        if execution_id not in self._actions_by_execution:
            self._actions_by_execution[execution_id] = []
        self._actions_by_execution[execution_id].append(action_id)
        
        logger.info(f"Tracked rollback action {action_id} for command '{command}'")
        
        return action
    
    def get_action(self, action_id: str) -> Optional[RollbackAction]:
        """Get a specific rollback action."""
        return self._actions.get(action_id)
    
    def get_actions_for_execution(self, execution_id: str) -> List[RollbackAction]:
        """Get all rollback actions for an execution."""
        action_ids = self._actions_by_execution.get(execution_id, [])
        return [self._actions[aid] for aid in action_ids if aid in self._actions]
    
    def get_all_actions(self) -> List[Dict[str, Any]]:
        """Get all tracked actions as dictionaries."""
        return [a.to_dict() for a in self._actions.values()]
    
    def get_rollback_command(self, command: str) -> Optional[str]:
        """Get the rollback method for a command."""
        cmd_info = self.ROLLBACK_COMMANDS.get(command)
        if not cmd_info:
            return None
        
        method = cmd_info.get("method")
        if method == "custom_script":
            return cmd_info.get("rollback_command")
        elif method == "timeout_zero":
            return f"{command} (timeout=0)"
        return None
    
    def is_reversible(self, command: str) -> bool:
        """Check if a command is reversible."""
        cmd_info = self.ROLLBACK_COMMANDS.get(command)
        return cmd_info is not None and cmd_info.get("reversible", False)
    
    def mark_rolled_back(self, action_id: str, result: Dict[str, Any]) -> None:
        """Mark an action as rolled back."""
        if action_id in self._actions:
            self._actions[action_id].rolled_back = True
            self._actions[action_id].rolled_back_at = datetime.utcnow().isoformat() + "Z"
            self._actions[action_id].rollback_result = result


# ============================================================================
# CACAO VARIABLE RESOLVER
# ============================================================================

class CACAOVariableResolver:
    """
    Resolves CACAO v2.0 variable references.
    
    Variable format: __variable_name__:value
    
    Resolution order:
    1. Runtime variables (from execution context)
    2. Step variables (step_variables in current step)
    3. Playbook variables (playbook_variables at playbook level)
    """
    
    VARIABLE_PATTERN = re.compile(r'__([a-zA-Z_][a-zA-Z0-9_]*)__:value')
    
    def __init__(self, playbook_variables: Dict[str, Any] = None):
        self.playbook_variables = playbook_variables or {}
        self.step_variables: Dict[str, Any] = {}
        self.runtime_variables: Dict[str, Any] = {}
    
    def set_step_variables(self, step_variables: Dict[str, Any]) -> None:
        """Set step-level variables for current step execution."""
        self.step_variables = step_variables or {}
    
    def set_runtime_variables(self, runtime_vars: Dict[str, Any]) -> None:
        """Set runtime variables (e.g., from execution context)."""
        # Normalize keys to include __ prefix/suffix
        normalized = {}
        for key, value in (runtime_vars or {}).items():
            if not key.startswith("__"):
                key = f"__{key}__"
            elif not key.endswith("__"):
                key = f"{key}__"
            normalized[key] = value
        self.runtime_variables = normalized
    
    def get_variable_value(self, var_name: str) -> Optional[str]:
        """Get the value of a variable by name."""
        # Normalize name format
        full_name = f"__{var_name}__" if not var_name.startswith("__") else var_name
        if not full_name.endswith("__"):
            full_name = f"{full_name}__"
        
        # Resolution order: runtime -> step -> playbook
        for source in [self.runtime_variables, self.step_variables, self.playbook_variables]:
            if full_name in source:
                var_def = source[full_name]
                if isinstance(var_def, dict):
                    return var_def.get("value")
                return var_def
        
        return None
    
    def resolve_string(self, text: str, strict: bool = False) -> str:
        """Resolve all variable references in a string."""
        if not text or not isinstance(text, str):
            return text
        
        def replace_var(match):
            var_name = match.group(1)
            value = self.get_variable_value(var_name)
            
            if value is None:
                if strict:
                    raise VariableResolutionError(
                        f"Variable '__{var_name}__' not found"
                    )
                return match.group(0)
            
            return str(value)
        
        return self.VARIABLE_PATTERN.sub(replace_var, text)
    
    def resolve_dict(self, data: Dict[str, Any], strict: bool = False) -> Dict[str, Any]:
        """Recursively resolve variables in a dictionary."""
        if not data:
            return data
        
        result = {}
        for key, value in data.items():
            if isinstance(value, str):
                result[key] = self.resolve_string(value, strict)
            elif isinstance(value, dict):
                result[key] = self.resolve_dict(value, strict)
            elif isinstance(value, list):
                result[key] = self.resolve_list(value, strict)
            else:
                result[key] = value
        return result
    
    def resolve_list(self, data: List[Any], strict: bool = False) -> List[Any]:
        """Recursively resolve variables in a list."""
        if not data:
            return data
        
        result = []
        for item in data:
            if isinstance(item, str):
                result.append(self.resolve_string(item, strict))
            elif isinstance(item, dict):
                result.append(self.resolve_dict(item, strict))
            elif isinstance(item, list):
                result.append(self.resolve_list(item, strict))
            else:
                result.append(item)
        return result


# ============================================================================
# COMMAND MAPPINGS
# ============================================================================

class WazuhCommandMappings:
    """
    Loads and manages D3FEND-to-Wazuh command mappings.
    
    This is a singleton that loads the configuration once from the
    WAZUH_COMMANDS_CONFIG environment variable path.
    """
    
    _instance = None
    _mappings: Optional[Dict[str, Any]] = None
    _loaded: bool = False
    
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    def load_mappings(self, config_path: str) -> None:
        """Load command mappings from config file."""
        path = Path(config_path)
        
        if not path.exists():
            raise FileNotFoundError(
                f"Wazuh commands config not found: {path}. "
                f"This file is required for D3FEND-to-Wazuh command mapping."
            )
        
        logger.info(f"Loading command mappings from {path}")
        
        with open(path, 'r') as f:
            self._mappings = json.load(f)
        
        # Validate required structure
        required_keys = ["technique_commands", "category_commands", "built_in_commands"]
        missing = [k for k in required_keys if k not in self._mappings]
        if missing:
            raise ValueError(
                f"Invalid wazuh_commands.json: missing required keys {missing}"
            )
        
        self._loaded = True
        
        tech_count = len(self._mappings.get("technique_commands", {}))
        cat_count = len(self._mappings.get("category_commands", {}))
        builtin_count = len(self._mappings.get("built_in_commands", {}))
        
        logger.info(
            f"Loaded {tech_count} technique mappings, "
            f"{cat_count} category mappings, "
            f"{builtin_count} built-in commands"
        )
    
    def ensure_loaded(self) -> None:
        """Ensure mappings are loaded."""
        if not self._loaded:
            raise RuntimeError(
                "Command mappings not loaded. Call load_mappings() first."
            )
    
    def get_command_for_technique(self, d3fend_id: str) -> Dict[str, Any]:
        """Get Wazuh command mapping for a D3FEND technique."""
        self.ensure_loaded()
        
        if d3fend_id not in self._mappings["technique_commands"]:
            raise WazuhCommandNotFoundError(
                f"No command mapping for D3FEND technique '{d3fend_id}'"
            )
        return self._mappings["technique_commands"][d3fend_id]
    
    def get_command_for_category(self, category: str) -> Dict[str, Any]:
        """Get default Wazuh command for a defense category."""
        self.ensure_loaded()
        
        category_lower = category.lower()
        if category_lower not in self._mappings["category_commands"]:
            raise WazuhCommandNotFoundError(
                f"No command mapping for category '{category}'"
            )
        return self._mappings["category_commands"][category_lower]
    
    def get_built_in_command(self, command: str) -> Dict[str, Any]:
        """Get built-in command details."""
        self.ensure_loaded()
        
        if command not in self._mappings["built_in_commands"]:
            raise WazuhCommandNotFoundError(
                f"Unknown built-in command '{command}'"
            )
        return self._mappings["built_in_commands"][command]
    
    def get_all_mappings(self) -> Dict[str, Any]:
        """Get all command mappings."""
        self.ensure_loaded()
        return self._mappings


class AgentMappings:
    """
    Loads and manages the agent-to-asset inventory.

    This singleton maps agent names to their monitored assets
    (containers, services) and AR capabilities.

    Supports two sources:
    - Agent Manager Service (preferred, if AGENT_MANAGER_URL is set)
    - Static JSON file (fallback)
    """

    _instance = None
    _mappings: Optional[Dict[str, Any]] = None
    _loaded: bool = False

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def load(self, config_path: str) -> None:
        """Load agent mappings from config file (static fallback)."""
        path = Path(config_path)

        if not path.exists():
            logger.warning(f"Agent mappings file not found: {path}. Agent asset enrichment disabled.")
            self._mappings = {"agents": {}}
            self._loaded = True
            return

        logger.info(f"Loading agent mappings from {path}")

        with open(path, 'r') as f:
            self._mappings = json.load(f)

        self._loaded = True
        agent_count = len(self._mappings.get("agents", {}))
        logger.info(f"Loaded {agent_count} agent mapping(s) from file")

    async def load_from_service(self, agent_manager_url: str, api_key: str) -> bool:
        """
        Load agent mappings from the Agent Manager Service.
        Falls back to static file if the service is unavailable.
        Returns True if successful, False otherwise.
        """
        from executor_api.core.clients import AgentManagerClient

        client = AgentManagerClient(agent_manager_url, api_key)
        data = await client.get_agent_mappings()

        if data and "agents" in data:
            self._mappings = data
            self._loaded = True
            agent_count = len(data.get("agents", {}))
            logger.info(f"Loaded {agent_count} agent mapping(s) from Agent Manager Service")
            return True

        logger.warning("Failed to load from Agent Manager Service, using file-based mappings")
        return False

    def get_agent(self, agent_name: str) -> Optional[Dict[str, Any]]:
        """Get mapping for a specific agent by name."""
        if not self._loaded:
            return None
        return self._mappings.get("agents", {}).get(agent_name)

    def get_monitored_containers(self, agent_name: str) -> List[str]:
        """Get the list of containers an agent monitors."""
        agent = self.get_agent(agent_name)
        if not agent:
            return []
        return agent.get("monitored_assets", {}).get("containers", [])

    def get_all(self) -> Dict[str, Any]:
        """Get all agent mappings."""
        if not self._loaded:
            return {}
        return self._mappings


# Global singleton instances
command_mappings = WazuhCommandMappings()
agent_mappings = AgentMappings()


def get_wazuh_command_for_defense(d3fend_id: str, category: str = None) -> Dict[str, Any]:
    """
    Get Wazuh command mapping for a D3FEND technique.
    Falls back to category mapping if technique not found.
    """
    try:
        return command_mappings.get_command_for_technique(d3fend_id)
    except WazuhCommandNotFoundError:
        if category:
            return command_mappings.get_command_for_category(category)
        raise


# WAZUH EXECUTOR

class WazuhExecutor:
    """
    Async Wazuh Manager API client.
    
    Handles:
    - JWT authentication with auto-refresh
    - Active Response command execution
    - Rollback execution
    - Agent management
    - Connection pooling and retry logic
    
    Wazuh API Base: https://documentation.wazuh.com/current/user-manual/api/reference.html
    """
    
    def __init__(self, config: WazuhConfig = None, **kwargs):
        """
        Initialize Wazuh executor.
        
        Args:
            config: WazuhConfig instance
            **kwargs: Alternative to config - manager_url, username, password, etc.
        """
        if config:
            self.config = config
        else:
            # Build config from kwargs or environment
            manager_url = kwargs.get("manager_url") or os.getenv("WAZUH_MANAGER_URL")
            username = kwargs.get("username") or os.getenv("WAZUH_API_USER")
            password = kwargs.get("password") or os.getenv("WAZUH_API_PASSWORD")
            
            if not all([manager_url, username, password]):
                raise EnvironmentError(
                    "Wazuh credentials required. Provide config or set "
                    "WAZUH_MANAGER_URL, WAZUH_API_USER, WAZUH_API_PASSWORD"
                )
            
            self.config = WazuhConfig(
                manager_url=manager_url.rstrip('/'),
                username=username,
                password=password,
                verify_ssl=kwargs.get("verify_ssl", 
                    os.getenv("WAZUH_VERIFY_SSL", "false").lower() == "true"),
                timeout=kwargs.get("timeout", 30),
                retry_attempts=kwargs.get("retry_attempts", 3),
                retry_delay=kwargs.get("retry_delay", 2.0)
            )
        
        self._token: Optional[str] = None
        self._token_expiry: Optional[datetime] = None
        self._client: Optional[httpx.AsyncClient] = None
        self._lock = asyncio.Lock()
        self._id_to_name: Dict[str, str] = {}  # agent ID → agent name cache
    
    async def _get_client(self) -> httpx.AsyncClient:
        """Get or create HTTP client with connection pooling."""
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                verify=self.config.verify_ssl,
                timeout=httpx.Timeout(
                    self.config.timeout,
                    connect=10.0,
                    read=self.config.timeout,
                    write=10.0
                ),
                limits=httpx.Limits(
                    max_keepalive_connections=5,
                    max_connections=10,
                    keepalive_expiry=30.0
                )
            )
        return self._client
    
    async def close(self) -> None:
        """Close the HTTP client and release resources."""
        if self._client and not self._client.is_closed:
            await self._client.aclose()
            self._client = None
        self._token = None
        self._token_expiry = None
    
    async def __aenter__(self):
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.close()
    
    def _is_token_valid(self) -> bool:
        """Check if current JWT token is still valid."""
        if not self._token or not self._token_expiry:
            return False
        margin = timedelta(seconds=self.config.token_refresh_margin)
        return datetime.utcnow() < (self._token_expiry - margin)
    
    async def authenticate(self) -> bool:
        """
        Authenticate with Wazuh Manager API.
        
        POST /security/user/authenticate
        Returns JWT token valid for ~15 minutes.
        """
        async with self._lock:
            if self._is_token_valid():
                return True
            
            logger.info(f"Authenticating with Wazuh Manager at {self.config.manager_url}")
            
            client = await self._get_client()
            
            try:
                response = await client.post(
                    f"{self.config.manager_url}/security/user/authenticate",
                    auth=(self.config.username, self.config.password),
                    headers={"Content-Type": "application/json"}
                )
                
                if response.status_code == 200:
                    data = response.json()
                    self._token = data.get("data", {}).get("token")
                    
                    if not self._token:
                        raise WazuhAuthenticationError(
                            "Authentication succeeded but no token in response",
                            response.status_code,
                            data
                        )
                    
                    # Wazuh tokens are valid for 900 seconds (15 minutes) by default
                    self._token_expiry = datetime.utcnow() + timedelta(minutes=15)
                    logger.info("Successfully authenticated with Wazuh Manager")
                    return True
                    
                elif response.status_code == 401:
                    raise WazuhAuthenticationError(
                        "Invalid credentials",
                        response.status_code,
                        response.json() if response.text else {}
                    )
                else:
                    error_data = response.json() if response.text else {}
                    raise WazuhAuthenticationError(
                        f"Authentication failed: HTTP {response.status_code}",
                        response.status_code,
                        error_data
                    )
                    
            except httpx.RequestError as e:
                raise WazuhConnectionError(
                    f"Cannot connect to Wazuh Manager at {self.config.manager_url}: {e}"
                )
    
    async def _ensure_authenticated(self) -> None:
        """Ensure we have a valid authentication token."""
        if not self._is_token_valid():
            await self.authenticate()
    
    async def _make_request(
        self,
        method: str,
        endpoint: str,
        data: Dict = None,
        params: Dict = None,
        retry: bool = True
    ) -> Dict[str, Any]:
        """
        Make an authenticated request to Wazuh API.
        
        Handles:
        - Token refresh on 401
        - Retry with exponential backoff
        - Error response parsing
        """
        await self._ensure_authenticated()
        
        client = await self._get_client()
        url = f"{self.config.manager_url}{endpoint}"
        
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Content-Type": "application/json"
        }
        
        last_error = None
        attempts = self.config.retry_attempts if retry else 1
        
        for attempt in range(attempts):
            try:
                logger.debug(f"Wazuh API {method} {endpoint} (attempt {attempt + 1})")
                
                response = await client.request(
                    method=method,
                    url=url,
                    headers=headers,
                    json=data,
                    params=params
                )
                
                # Handle token expiry
                if response.status_code == 401:
                    logger.info("Token expired, re-authenticating...")
                    self._token = None
                    await self.authenticate()
                    headers["Authorization"] = f"Bearer {self._token}"
                    continue
                
                response_data = response.json() if response.text else {}
                
                # Check for API errors
                if response.status_code >= 400:
                    error_msg = response_data.get("message", response.text)
                    raise WazuhAPIError(
                        f"Wazuh API error: {error_msg}",
                        response.status_code,
                        response_data
                    )
                
                return response_data
                
            except httpx.RequestError as e:
                last_error = e
                logger.warning(f"Request attempt {attempt + 1} failed: {e}")
                
                if attempt < attempts - 1:
                    delay = self.config.retry_delay * (2 ** attempt)
                    logger.info(f"Retrying in {delay} seconds...")
                    await asyncio.sleep(delay)
        
        raise WazuhConnectionError(
            f"Request failed after {attempts} attempts: {last_error}"
        )
    
    # ========================================================================
    # AGENT OPERATIONS
    # ========================================================================
    
    async def get_agents(
        self,
        agent_id: str = None,
        status: str = None,
        group: str = None,
        limit: int = 500
    ) -> List[Dict[str, Any]]:
        """
        Get Wazuh agents.
        
        GET /agents
        GET /agents/{agent_id}
        """
        params = {"limit": limit}
        
        if status:
            params["status"] = status
        if group:
            params["group"] = group
        
        try:
            if agent_id:
                response = await self._make_request("GET", f"/agents?agents_list={agent_id}")
            else:
                response = await self._make_request("GET", "/agents", params=params)
            
            return response.get("data", {}).get("affected_items", [])
            
        except WazuhAPIError as e:
            if e.status_code == 404:
                return []
            raise
    
    async def resolve_agent_names_to_ids(self, names: List[str]) -> List[str]:
        """
        Resolve a list of agent names to their Wazuh agent IDs.

        Fetches all agents from the Wazuh Manager and maps name -> id.
        Raises WazuhAgentNotFoundError if any name is not found.
        """
        all_agents = await self.get_agents()
        name_to_id = {a["name"]: a["id"] for a in all_agents if "name" in a and "id" in a}

        # Update reverse cache (ID → name) for asset enrichment
        self._id_to_name = {a["id"]: a["name"] for a in all_agents if "name" in a and "id" in a}

        ids = []
        not_found = []
        for name in names:
            if name in name_to_id:
                ids.append(name_to_id[name])
            else:
                not_found.append(name)

        if not_found:
            available = list(name_to_id.keys())
            raise WazuhAgentNotFoundError(
                f"Agents not found by name: {not_found}. Available agents: {available}"
            )

        return ids

    async def restart_agent(self, agent_id: str) -> ExecutionResult:
        """
        Restart a Wazuh agent.
        
        PUT /agents/{agent_id}/restart
        """
        start_time = datetime.utcnow()
        
        try:
            response = await self._make_request(
                "PUT",
                f"/agents/{agent_id}/restart"
            )
            
            affected = response.get("data", {}).get("affected_items", [])
            failed = response.get("data", {}).get("failed_items", [])
            
            return ExecutionResult(
                success=len(failed) == 0,
                status=ExecutionStatus.SUCCESS.value if not failed else ExecutionStatus.FAILED.value,
                message=response.get("message", f"Restart initiated for agent {agent_id}"),
                data=response.get("data", {}),
                affected_agents=affected,
                failed_agents=[f.get("id") for f in failed],
                duration_ms=(datetime.utcnow() - start_time).total_seconds() * 1000
            )
            
        except WazuhAPIError as e:
            return ExecutionResult(
                success=False,
                status=ExecutionStatus.FAILED.value,
                message=f"Failed to restart agent: {e.message}",
                error=str(e),
                affected_agents=[],
                failed_agents=[agent_id],
                duration_ms=(datetime.utcnow() - start_time).total_seconds() * 1000
            )
    
    # ACTIVE RESPONSE EXECUTION
    
    async def execute_active_response(
        self,
        command: str,
        agent_list: List[str],
        arguments: List[str] = None,
        alert: Dict[str, Any] = None,
        custom: bool = False
    ) -> ExecutionResult:
        """
        Execute a Wazuh Active Response command.
        
        PUT /active-response
        
        Args:
            command: Command name (e.g., "firewall-drop", "host-deny")
            agent_list: List of agent IDs to execute on
            arguments: Optional command arguments
            alert: Alert data containing srcip, dstuser, etc.
            custom: True if this is a custom script (not built-in)
        
        Wazuh AR API expects:
        {
            "command": "firewall-drop",
            "arguments": [],
            "alert": {
                "data": {"srcip": "1.2.3.4"},
                "rule": {"description": "..."}
            }
        }
        """
        start_time = datetime.utcnow()
        
        # Validate inputs
        if not command:
            return ExecutionResult(
                success=False,
                status=ExecutionStatus.FAILED.value,
                message="Command name is required",
                duration_ms=0
            )
        
        if not agent_list:
            return ExecutionResult(
                success=False,
                status=ExecutionStatus.FAILED.value,
                message="At least one agent ID is required",
                duration_ms=0
            )
        
        # Enrich arguments from agent mappings when not explicitly provided
        enriched_args = list(arguments) if arguments else []
        if not enriched_args:
            for aid in agent_list:
                agent_name = self._id_to_name.get(str(aid))
                if agent_name:
                    containers = agent_mappings.get_monitored_containers(agent_name)
                    if containers:
                        enriched_args = containers
                        logger.info(
                            f"Enriched '{command}' args from agent mapping "
                            f"'{agent_name}': {containers}"
                        )
                    break  # use the first agent's mapping

        # Build request body per Wazuh API spec
        request_body = {
            "command": command,
            "arguments": enriched_args,
            "alert": alert or {}
        }
        
        # Custom scripts require "custom" flag or "!" prefix
        if custom:
            request_body["custom"] = True
        
        # Build agents parameter
        agents_param = ",".join(str(a) for a in agent_list)
        
        logger.info(
            f"Executing active response '{command}' on agents: {agents_param}"
        )
        logger.debug(f"Request body: {json.dumps(request_body)}")
        
        try:
            response = await self._make_request(
                method="PUT",
                endpoint="/active-response",
                data=request_body,
                params={"agents_list": agents_param}
            )
            
            # Parse response
            data = response.get("data", {})
            affected = data.get("affected_items", [])
            failed = data.get("failed_items", [])
            
            # Build result
            success = len(failed) == 0 and len(affected) > 0
            
            result = ExecutionResult(
                success=success,
                status=ExecutionStatus.SUCCESS.value if success else ExecutionStatus.FAILED.value,
                message=response.get("message", "Active response sent"),
                data=data,
                affected_agents=[str(a) for a in affected],
                failed_agents=[str(f.get("id", f)) for f in failed],
                duration_ms=(datetime.utcnow() - start_time).total_seconds() * 1000,
                rollback_info={
                    "command": command,
                    "alert": alert,
                    "custom": custom
                } if success else None
            )
            
            if failed:
                result.error = f"Failed on agents: {result.failed_agents}"
            
            logger.info(
                f"Active response result: {result.status}, "
                f"affected={len(affected)}, failed={len(failed)}"
            )
            
            return result
            
        except WazuhAPIError as e:
            logger.error(f"Active response failed: {e.message}")
            return ExecutionResult(
                success=False,
                status=ExecutionStatus.FAILED.value,
                message=f"Active response failed: {e.message}",
                error=str(e),
                affected_agents=[],
                failed_agents=agent_list,
                duration_ms=(datetime.utcnow() - start_time).total_seconds() * 1000
            )
    
    # ROLLBACK EXECUTION
    
    async def execute_rollback(
        self,
        command: str,
        agents: List[str],
        alert_data: Dict[str, Any],
        custom: bool = False
    ) -> ExecutionResult:
        """
        Execute a rollback (undo) for a previously executed command.
        
        Wazuh Active Response scripts support rollback via:
        1. timeout=0 argument: Triggers the "delete" action in the script
        2. Custom rollback scripts: e.g., enable-account for disable-account
        
        The standard AR scripts (firewall-drop, host-deny, route-null) check
        the timeout and if 0, they remove the previously applied rule/entry.
        """
        start_time = datetime.utcnow()
        
        rollback_info = RollbackManager.ROLLBACK_COMMANDS.get(command)
        
        if not rollback_info:
            return ExecutionResult(
                success=False,
                status=ExecutionStatus.FAILED.value,
                message=f"Unknown command '{command}', cannot determine rollback method",
                duration_ms=0
            )
        
        if not rollback_info.get("reversible", False):
            return ExecutionResult(
                success=False,
                status=ExecutionStatus.FAILED.value,
                message=f"Command '{command}' is not reversible",
                duration_ms=0
            )
        
        method = rollback_info.get("method")
        
        if method == "timeout_zero":
            # Standard rollback: send same command with timeout=0
            # This triggers the delete/undo action in the AR script
            logger.info(f"Rolling back '{command}' via timeout=0 method")
            
            # The AR scripts check for timeout parameter
            # When timeout is 0 or "delete" is in arguments, they undo the action
            rollback_args = ["0"]  # Timeout 0 triggers delete
            
            return await self.execute_active_response(
                command=command,
                agent_list=agents,
                arguments=rollback_args,
                alert=alert_data,
                custom=custom
            )
            
        elif method == "custom_script":
            # Requires a separate rollback script
            rollback_command = rollback_info.get("rollback_command")
            
            if not rollback_command:
                return ExecutionResult(
                    success=False,
                    status=ExecutionStatus.FAILED.value,
                    message=f"No rollback command configured for '{command}'",
                    duration_ms=0
                )
            
            logger.info(f"Rolling back '{command}' via custom script '{rollback_command}'")
            
            return await self.execute_active_response(
                command=rollback_command,
                agent_list=agents,
                arguments=[],
                alert=alert_data,
                custom=True  # Rollback scripts are typically custom
            )
        
        else:
            return ExecutionResult(
                success=False,
                status=ExecutionStatus.FAILED.value,
                message=f"Unknown rollback method '{method}' for command '{command}'",
                duration_ms=(datetime.utcnow() - start_time).total_seconds() * 1000
            )
    
    # ========================================================================
    # PLAYBOOK EXECUTION
    # ========================================================================
    
    async def execute_playbook(
        self,
        playbook: Dict[str, Any],
        agents: List[str],
        dry_run: bool = False,
        context: Dict[str, Any] = None,
        rollback_manager: RollbackManager = None
    ) -> Dict[str, Any]:
        """
        Execute a CACAO v2.0 playbook.
        
        Handles:
        - Variable resolution from playbook_variables and context
        - Agent/target definition resolution
        - Step-by-step workflow execution
        - Rollback tracking for executed commands
        """
        playbook_id = playbook.get("id", "unknown")
        playbook_name = playbook.get("name", "Unnamed Playbook")
        
        logger.info(f"Executing playbook: {playbook_name} ({playbook_id})")
        logger.info(f"Target agents: {agents}, dry_run: {dry_run}")
        
        start_time = datetime.utcnow()
        
        # Initialize variable resolver
        resolver = CACAOVariableResolver(
            playbook_variables=playbook.get("playbook_variables", {})
        )
        
        # Set runtime variables from context. Map caller-friendly keys
        # (client_ip, target_user) onto the CACAO __variables__ the playbook
        # uses, so upstream callers don't have to know CACAO's naming.
        runtime_vars = dict(context) if context else {}
        if context:
            if context.get("client_ip"):
                runtime_vars["__source_ip__"] = context["client_ip"]
            if context.get("target_user"):
                runtime_vars["__target_user__"] = context["target_user"]
        runtime_vars["__target_agents__"] = ",".join(str(a) for a in agents)
        runtime_vars["__execution_mode__"] = "dry-run" if dry_run else "live"
        resolver.set_runtime_variables(runtime_vars)
        
        # Get definitions
        agent_definitions = playbook.get("agent_definitions", {})
        target_definitions = playbook.get("target_definitions", {})
        
        # Initialize results
        results = {
            "playbook_id": playbook_id,
            "playbook_name": playbook_name,
            "start_time": start_time.isoformat() + "Z",
            "dry_run": dry_run,
            "target_agents": agents,
            "context": context or {},
            "steps_executed": {},
            "variables_final": {},
            "rollback_actions": [],
            "overall_status": ExecutionStatus.SUCCESS.value
        }
        
        workflow = playbook.get("workflow", {})
        if not workflow:
            results["overall_status"] = ExecutionStatus.FAILED.value
            results["error"] = "Playbook has no workflow steps"
            return results
        
        # Find start step
        start_step_id = playbook.get("workflow_start")
        if not start_step_id:
            for step_id, step in workflow.items():
                if step.get("type") == "start":
                    start_step_id = step_id
                    break
        
        if not start_step_id or start_step_id not in workflow:
            results["overall_status"] = ExecutionStatus.FAILED.value
            results["error"] = f"Invalid workflow_start: {start_step_id}"
            return results
        
        # Execute workflow
        current_step_id = start_step_id
        executed_count = 0
        max_steps = len(workflow) + 10  # Prevent infinite loops
        
        while current_step_id and executed_count < max_steps:
            if current_step_id not in workflow:
                logger.warning(f"Step not found in workflow: {current_step_id}")
                break
            
            step = workflow[current_step_id]
            step_type = step.get("type", "action")
            
            # Set step variables
            resolver.set_step_variables(step.get("step_variables", {}))
            
            # Execute step
            step_result = await self._execute_workflow_step(
                step=step,
                step_id=current_step_id,
                agents=agents,
                resolver=resolver,
                agent_definitions=agent_definitions,
                target_definitions=target_definitions,
                dry_run=dry_run,
                rollback_manager=rollback_manager,
                execution_id=playbook_id
            )
            
            results["steps_executed"][current_step_id] = step_result
            executed_count += 1
            
            # Track rollback actions
            if step_result.get("rollback_action"):
                results["rollback_actions"].append(step_result["rollback_action"])
            
            # Handle failure
            if step_result.get("status") == ExecutionStatus.FAILED.value:
                results["overall_status"] = ExecutionStatus.FAILED.value
                results["failed_step"] = current_step_id
                
                if step.get("on_failure"):
                    current_step_id = step["on_failure"]
                    continue
                break
            
            # Determine next step
            if step_type == "end":
                break
            elif step.get("on_success"):
                current_step_id = step["on_success"]
            elif step.get("on_completion"):
                current_step_id = step["on_completion"]
            else:
                # No next step defined, check if we've reached an implicit end
                break
        
        results["end_time"] = datetime.utcnow().isoformat() + "Z"
        results["steps_total"] = len(workflow)
        results["steps_completed"] = executed_count
        results["duration_ms"] = (datetime.utcnow() - start_time).total_seconds() * 1000
        results["variables_final"] = resolver.runtime_variables
        
        logger.info(
            f"Playbook execution completed: {results['overall_status']}, "
            f"steps={executed_count}/{len(workflow)}"
        )
        
        return results
    
    async def _execute_workflow_step(
        self,
        step: Dict[str, Any],
        step_id: str,
        agents: List[str],
        resolver: CACAOVariableResolver,
        agent_definitions: Dict[str, Any],
        target_definitions: Dict[str, Any],
        dry_run: bool,
        rollback_manager: Optional[RollbackManager],
        execution_id: str
    ) -> Dict[str, Any]:
        """Execute a single workflow step."""
        step_name = step.get("name", step_id)
        step_type = step.get("type", "action")
        
        start_time = datetime.utcnow()
        
        logger.info(f"Executing step: {step_name} (type={step_type})")
        
        result = {
            "step_id": step_id,
            "name": step_name,
            "type": step_type,
            "timestamp": start_time.isoformat() + "Z",
            "dry_run": dry_run
        }
        
        # Handle special step types
        if step_type == "start":
            result["status"] = ExecutionStatus.SUCCESS.value
            result["message"] = "Workflow started"
            return result
        
        if step_type == "end":
            result["status"] = ExecutionStatus.SUCCESS.value
            result["message"] = "Workflow completed"
            return result
        
        if step_type == "playbook-action":
            result["status"] = ExecutionStatus.SKIPPED.value
            result["message"] = "Nested playbook execution not supported"
            return result
        
        # Handle action steps
        if step_type == "action":
            commands = step.get("commands", [])
            
            if not commands:
                result["status"] = ExecutionStatus.SKIPPED.value
                result["message"] = "No commands in step"
                return result
            
            # Dry run simulation
            if dry_run:
                result["status"] = ExecutionStatus.SIMULATED.value
                result["message"] = f"DRY-RUN: Would execute {len(commands)} command(s)"
                result["simulated_commands"] = []
                
                for cmd in commands:
                    resolved_cmd = resolver.resolve_string(cmd.get("command", ""))
                    result["simulated_commands"].append({
                        "type": cmd.get("type"),
                        "command": resolved_cmd,
                        "description": cmd.get("description")
                    })
                
                return result
            
            # Real execution
            command_results = []
            rollback_action = None
            
            for cmd in commands:
                cmd_result = await self._execute_command(
                    command=cmd,
                    agents=agents,
                    resolver=resolver
                )
                command_results.append(cmd_result)
                
                # Track for rollback if successful
                if cmd_result.get("success") and rollback_manager:
                    cmd_name = self._extract_command_name(cmd, resolver)
                    if cmd_name and rollback_manager.is_reversible(cmd_name):
                        action = rollback_manager.track_action(
                            execution_id=execution_id,
                            command=cmd_name,
                            agents=agents,
                            alert_data=cmd_result.get("alert_data", {}),
                            custom=cmd.get("custom", False)
                        )
                        if action:
                            rollback_action = action.to_dict()
                
                # Stop on failure
                if not cmd_result.get("success", False):
                    result["status"] = ExecutionStatus.FAILED.value
                    result["error"] = cmd_result.get("error")
                    result["command_results"] = command_results
                    result["duration_ms"] = (datetime.utcnow() - start_time).total_seconds() * 1000
                    return result
            
            result["status"] = ExecutionStatus.SUCCESS.value
            result["message"] = f"Executed {len(commands)} command(s)"
            result["command_results"] = command_results
            result["rollback_action"] = rollback_action
        
        else:
            result["status"] = ExecutionStatus.SKIPPED.value
            result["message"] = f"Unsupported step type: {step_type}"
        
        result["duration_ms"] = (datetime.utcnow() - start_time).total_seconds() * 1000
        return result
    
    async def _execute_command(
        self,
        command: Dict[str, Any],
        agents: List[str],
        resolver: CACAOVariableResolver
    ) -> Dict[str, Any]:
        """Execute a single CACAO command."""
        cmd_type = command.get("type", "http-api")
        cmd_string = command.get("command", "")
        
        # Resolve variables
        resolved_command = resolver.resolve_string(cmd_string)
        resolved_content = None
        
        if command.get("content"):
            resolved_content = resolver.resolve_string(command["content"])
        
        result = {
            "type": cmd_type,
            "command": resolved_command,
            "timestamp": datetime.utcnow().isoformat() + "Z"
        }
        
        try:
            if cmd_type == "http-api":
                # Parse the command for Active Response
                ar_result = await self._handle_http_api_command(
                    resolved_command,
                    resolved_content,
                    agents,
                    command.get("custom", False)
                )
                result.update(ar_result)
                
            elif cmd_type == "bash":
                # Execute as custom script
                exec_result = await self.execute_active_response(
                    command=resolved_command,
                    agent_list=agents,
                    arguments=[],
                    custom=True
                )
                result["success"] = exec_result.success
                result["status"] = exec_result.status
                result["message"] = exec_result.message
                result["data"] = exec_result.data
                
            elif cmd_type == "manual":
                result["success"] = True
                result["status"] = ExecutionStatus.MANUAL.value
                result["message"] = f"Manual action required: {resolved_command}"
                
            else:
                result["success"] = False
                result["status"] = ExecutionStatus.SKIPPED.value
                result["message"] = f"Unsupported command type: {cmd_type}"
                
        except Exception as e:
            logger.error(f"Command execution error: {e}")
            result["success"] = False
            result["status"] = ExecutionStatus.FAILED.value
            result["error"] = str(e)
        
        return result
    
    async def _handle_http_api_command(
        self,
        command: str,
        content: Optional[str],
        agents: List[str],
        custom: bool
    ) -> Dict[str, Any]:
        """Handle HTTP-API command type for Active Response."""
        # Parse content if JSON
        data = {}
        if content:
            try:
                data = json.loads(content)
            except json.JSONDecodeError:
                pass
        
        # Extract command name from data or command string
        command_name = data.get("command")
        if not command_name:
            if "/active-response" in command:
                raise WazuhCommandNotFoundError(
                    "HTTP-API active-response step has no resolved command name; "
                    "check the playbook's variable resolution"
                )
            command_name = command.split()[1] if " " in command else command
        
        # Execute
        exec_result = await self.execute_active_response(
            command=command_name,
            agent_list=agents,
            arguments=data.get("arguments", []),
            alert=data.get("alert", {}),
            custom=custom or data.get("custom", False)
        )
        
        return {
            "success": exec_result.success,
            "status": exec_result.status,
            "message": exec_result.message,
            "data": exec_result.data,
            "affected_agents": exec_result.affected_agents,
            "alert_data": data.get("alert", {})
        }
    
    def _extract_command_name(
        self,
        command: Dict[str, Any],
        resolver: CACAOVariableResolver
    ) -> Optional[str]:
        """Extract the command name from a CACAO command object."""
        content = command.get("content")
        if content:
            resolved = resolver.resolve_string(content)
            try:
                data = json.loads(resolved)
                return data.get("command")
            except:
                pass
        return None
    
    # ========================================================================
    # HEALTH CHECK
    # ========================================================================
    
    async def health_check(self) -> Dict[str, Any]:
        """
        Check Wazuh Manager connectivity and status.
        
        GET /manager/info
        """
        result = {
            "wazuh_manager": {
                "url": self.config.manager_url,
                "status": "unknown"
            },
            "authentication": {
                "status": "unknown"
            },
            "timestamp": datetime.utcnow().isoformat() + "Z"
        }
        
        try:
            # Test authentication
            await self.authenticate()
            result["authentication"]["status"] = "ok"
            
            # Get manager info
            response = await self._make_request("GET", "/manager/info")
            
            info = response.get("data", {}).get("affected_items", [{}])[0]
            
            result["wazuh_manager"]["status"] = "connected"
            result["wazuh_manager"]["info"] = {
                "version": info.get("version"),
                "compilation_date": info.get("compilation_date"),
                "type": info.get("type"),
                "max_agents": info.get("max_agents"),
                "ruleset_version": info.get("ruleset_version")
            }
            
        except WazuhAuthenticationError as e:
            result["authentication"]["status"] = "failed"
            result["authentication"]["error"] = str(e)
            result["wazuh_manager"]["status"] = "auth_failed"
            
        except WazuhConnectionError as e:
            result["wazuh_manager"]["status"] = "unreachable"
            result["wazuh_manager"]["error"] = str(e)
            
        except Exception as e:
            result["wazuh_manager"]["status"] = "error"
            result["wazuh_manager"]["error"] = str(e)
        
        return result
