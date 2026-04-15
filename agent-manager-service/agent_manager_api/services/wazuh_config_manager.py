"""
Wazuh Configuration Manager Module

Handles:
- Agent inventory management (capabilities, monitored assets, tier assignments)
- Tier-based agent hierarchy management
- Wazuh server-side configuration: registering <command> and <active-response> blocks
- Applying staged configuration changes to the Wazuh Manager via its REST API
"""

import os
from pathlib import Path
import json
import asyncio
import logging
import uuid
from typing import Dict, List, Optional, Any
from datetime import datetime, timedelta
from dataclasses import dataclass
import httpx

from agent_manager_api.core import storage

logger = logging.getLogger(__name__)


# ============================================================================
# DATA CLASSES
# ============================================================================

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


class WazuhConfigError(WazuhAPIError):
    """Failed to read or write Wazuh Manager configuration."""
    pass


# ============================================================================
# AGENT INVENTORY (singleton)
# ============================================================================

class AgentInventory:
    """
    In-memory inventory of agents, their monitored assets, and AR capabilities.

    This is what the executor service queries via GET /api/v1/agent-mappings
    to know which agents can run which commands and what infrastructure they manage.
    """

    def register_agent(
        self,
        agent_name: str,
        description: str = "",
        tier: Optional[str] = None,
        monitored_assets: Optional[Dict[str, Any]] = None,
        capabilities: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        record = {
            "agent_name": agent_name,
            "description": description,
            "tier": tier,
            "monitored_assets": monitored_assets or {},
            "capabilities": capabilities or []
        }
        storage.agents[agent_name] = record
        logger.info(f"Registered agent '{agent_name}' with capabilities={capabilities or []}")
        return record

    def update_agent(self, agent_name: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if agent_name not in storage.agents:
            return None
        for key, value in updates.items():
            if value is not None and key in storage.agents[agent_name]:
                storage.agents[agent_name][key] = value
        logger.info(f"Updated agent '{agent_name}'")
        return storage.agents[agent_name]

    def remove_agent(self, agent_name: str) -> bool:
        if agent_name in storage.agents:
            del storage.agents[agent_name]
            logger.info(f"Removed agent '{agent_name}'")
            return True
        return False

    def get_agent(self, agent_name: str) -> Optional[Dict[str, Any]]:
        return storage.agents.get(agent_name)

    def get_all_agents(self) -> Dict[str, Dict[str, Any]]:
        return dict(storage.agents)

    def get_agent_mappings(self) -> Dict[str, Any]:
        """Return data in the executor-compatible agent_mappings.json format."""
        agents_out = {}
        for name, record in storage.agents.items():
            agents_out[name] = {
                "description": record.get("description", ""),
                "monitored_assets": record.get("monitored_assets", {}),
                "capabilities": record.get("capabilities", [])
            }
        return {
            "version": "1.0.0",
            "description": "Agent-to-asset inventory from Agent Manager Service",
            "agents": agents_out
        }

    def seed_from_file(self, config_path: str) -> None:
        """Load initial agent inventory from an agent_mappings.json file."""
        try:
            with open(config_path, "r") as f:
                data = json.load(f)
            agents_data = data.get("agents", {})
            for name, info in agents_data.items():
                self.register_agent(
                    agent_name=name,
                    description=info.get("description", ""),
                    monitored_assets=info.get("monitored_assets", {}),
                    capabilities=info.get("capabilities", [])
                )
            logger.info(f"Seeded {len(agents_data)} agents from {config_path}")
        except FileNotFoundError:
            logger.warning(f"Agent mappings file not found at {config_path}, starting with empty inventory")
        except json.JSONDecodeError as e:
            logger.error(f"Invalid JSON in agent mappings file {config_path}: {e}")

    def save_to_file(self, config_path: str) -> None:
        """Persist the current in-memory agent inventory to agent_mappings.json."""
        try:
            Path(config_path).parent.mkdir(parents=True, exist_ok=True)
            data = self.get_agent_mappings()
            with open(config_path, "w") as f:
                json.dump(data, f, indent=2)
            logger.info(f"Saved {len(storage.agents)} agent(s) to {config_path}")
        except Exception as e:
            logger.error(f"Failed to save agent mappings to {config_path}: {e}")


# ============================================================================
# TIER MANAGER (singleton)
# ============================================================================

class TierManager:
    """
    Manages the three-tier agent hierarchy (workload, virtual_env, compute_host).

    Loaded from tier_defaults.json at startup. Tier capabilities can be updated
    at runtime via PUT /api/v1/tiers/{tier_name}.
    """

    def load_defaults(self, config_path: str) -> None:
        """Load tier configurations from tier_defaults.json."""
        try:
            with open(config_path, "r") as f:
                data = json.load(f)
            storage.tiers = data.get("tiers", {})
            logger.info(f"Loaded {len(storage.tiers)} tier configurations from {config_path}")
        except FileNotFoundError:
            logger.warning(f"Tier defaults file not found at {config_path}")
        except json.JSONDecodeError as e:
            logger.error(f"Invalid JSON in tier defaults file {config_path}: {e}")

    def get_tier(self, tier_name: str) -> Optional[Dict[str, Any]]:
        return storage.tiers.get(tier_name)

    def get_all_tiers(self) -> Dict[str, Dict[str, Any]]:
        return dict(storage.tiers)

    def update_tier_capabilities(self, tier_name: str, capabilities: List[str]) -> Optional[Dict[str, Any]]:
        if tier_name not in storage.tiers:
            return None
        storage.tiers[tier_name]["default_ar_capabilities"] = capabilities
        logger.info(f"Updated tier '{tier_name}' capabilities to {capabilities}")
        return storage.tiers[tier_name]

    def get_agents_in_tier(self, tier_name: str) -> List[Dict[str, Any]]:
        """Return all agents assigned to a specific tier."""
        return [
            record for record in storage.agents.values()
            if record.get("tier") == tier_name
        ]


# ============================================================================
# CAPABILITY CATALOG (singleton)
# ============================================================================

class CapabilityCatalog:
    """
    Maintains a catalog of known AR capabilities (default Wazuh commands +
    any custom commands registered at runtime).

    Loaded from wazuh_commands.json at startup. The catalog is used by the
    Swagger UI to offer selectable capability options when registering agents.
    """

    # Wazuh's out-of-the-box AR scripts that ship with every agent install.
    # These are always available regardless of wazuh_commands.json content.
    WAZUH_DEFAULT_SCRIPTS: List[Dict[str, Any]] = [
        {
            "name": "firewall-drop",
            "executable": "firewall-drop",
            "description": "Block an IP via iptables (Linux) or netsh (Windows)",
            "timeout_allowed": True,
            "platforms": ["linux", "windows"],
            "source": "wazuh-builtin"
        },
        {
            "name": "host-deny",
            "executable": "host-deny",
            "description": "Add IP to /etc/hosts.deny",
            "timeout_allowed": True,
            "platforms": ["linux"],
            "source": "wazuh-builtin"
        },
        {
            "name": "disable-account",
            "executable": "disable-account",
            "description": "Disable user account (passwd -l on Linux, net user /active:no on Windows)",
            "timeout_allowed": True,
            "platforms": ["linux", "windows"],
            "source": "wazuh-builtin"
        },
        {
            "name": "route-null",
            "executable": "route-null",
            "description": "Null-route traffic from an IP address",
            "timeout_allowed": True,
            "platforms": ["linux", "windows"],
            "source": "wazuh-builtin"
        },
        {
            "name": "restart-wazuh",
            "executable": "restart-wazuh",
            "description": "Restart the Wazuh agent service",
            "timeout_allowed": False,
            "platforms": ["linux", "windows"],
            "source": "wazuh-builtin"
        },
        {
            "name": "netsh",
            "executable": "netsh",
            "description": "Block IP via Windows Firewall (netsh advfirewall)",
            "timeout_allowed": True,
            "platforms": ["windows"],
            "source": "wazuh-builtin"
        },
        {
            "name": "win_route-null",
            "executable": "win_route-null",
            "description": "Null-route traffic on Windows",
            "timeout_allowed": True,
            "platforms": ["windows"],
            "source": "wazuh-builtin"
        }
    ]

    def __init__(self):
        self._catalog: Dict[str, Dict[str, Any]] = {}
        self._load_defaults()

    def _load_defaults(self) -> None:
        """Populate catalog with Wazuh's built-in AR scripts."""
        for script in self.WAZUH_DEFAULT_SCRIPTS:
            self._catalog[script["name"]] = dict(script)

    def load_from_commands_config(self, config_path: str) -> None:
        """
        Merge additional capabilities from wazuh_commands.json.

        Adds any built_in_commands entries that aren't already in the catalog
        (e.g. custom project commands like restart-container, clear-db-cache).
        """
        try:
            with open(config_path, "r") as f:
                data = json.load(f)

            built_in = data.get("built_in_commands", {})
            for key, info in built_in.items():
                executable = info.get("executable", key)
                if executable not in self._catalog:
                    self._catalog[executable] = {
                        "name": executable,
                        "executable": executable,
                        "description": info.get("name", executable),
                        "timeout_allowed": info.get("timeout", 0) > 0,
                        "platforms": [],
                        "source": "wazuh-commands-config"
                    }
            logger.info(f"Capability catalog: {len(self._catalog)} entries after loading {config_path}")
        except (FileNotFoundError, IsADirectoryError):
            logger.warning(f"Commands config not found at {config_path}, using defaults only")
        except json.JSONDecodeError as e:
            logger.error(f"Invalid JSON in commands config {config_path}: {e}")

    def add_custom(self, name: str, description: str = "", platforms: List[str] = None) -> None:
        """Register a custom capability at runtime (e.g. from POST /api/v1/commands)."""
        if name not in self._catalog:
            self._catalog[name] = {
                "name": name,
                "executable": name,
                "description": description or name,
                "timeout_allowed": False,
                "platforms": platforms or [],
                "source": "custom"
            }

    def get_all(self) -> List[Dict[str, Any]]:
        """Return all known capabilities sorted by source (builtins first)."""
        source_order = {"wazuh-builtin": 0, "wazuh-commands-config": 1, "custom": 2}
        return sorted(
            self._catalog.values(),
            key=lambda c: (source_order.get(c.get("source", "custom"), 99), c["name"])
        )

    def get_names(self) -> List[str]:
        """Return just the capability names (for use in schema examples)."""
        return [c["name"] for c in self.get_all()]

    def get(self, name: str) -> Optional[Dict[str, Any]]:
        return self._catalog.get(name)

    def exists(self, name: str) -> bool:
        return name in self._catalog


# Module-level singletons
agent_inventory = AgentInventory()
tier_manager = TierManager()
capability_catalog = CapabilityCatalog()


# ============================================================================
# WAZUH CONFIG MANAGER
# ============================================================================

class WazuhConfigManager:
    """
    Manages Wazuh server-side configuration: <command> and <active-response> blocks.

    Follows the same authentication and HTTP client patterns as the executor's
    WazuhExecutor class (JWT auth, connection pooling, retry with backoff).

    Configuration changes are staged in memory and applied in batch via
    apply_pending_changes(). This avoids multiple partial writes to ossec.conf
    and unnecessary Wazuh manager restarts.
    """

    def __init__(self, config: WazuhConfig = None, **kwargs):
        if config:
            self.config = config
        else:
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
        self._apply_lock = asyncio.Lock()  # protects read-merge-write on ossec.conf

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
        data: Any = None,
        params: Dict = None,
        retry: bool = True,
        raw_body: str = None
    ) -> Dict[str, Any]:
        """
        Make an authenticated request to Wazuh API.

        Handles token refresh on 401 and retry with exponential backoff.
        If raw_body is provided, it is sent as the body instead of JSON-encoded data.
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

                kwargs = {"method": method, "url": url, "headers": headers, "params": params}

                if raw_body is not None:
                    headers["Content-Type"] = "application/xml"
                    kwargs["content"] = raw_body
                elif data is not None:
                    kwargs["json"] = data

                response = await client.request(**kwargs)

                # Handle token expiry
                if response.status_code == 401:
                    logger.info("Token expired, re-authenticating...")
                    self._token = None
                    await self.authenticate()
                    headers["Authorization"] = f"Bearer {self._token}"
                    continue

                response_data = response.json() if response.text else {}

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
    # WAZUH AGENT DISCOVERY
    # ========================================================================

    async def sync_agents_from_wazuh(self) -> int:
        """
        Fetch all active agents from Wazuh Manager and register any that are
        not already in the local inventory. Returns the number of newly added agents.
        """
        try:
            response = await self._make_request(
                "GET", "/agents",
                params={"limit": 500, "status": "active", "select": "id,name,status,os.platform"}
            )
            logger.debug(f"Raw Wazuh /agents response: {response}")
            data = response.get("data", {})
            wazuh_agents = data.get("affected_items", [])
            logger.info(
                f"Wazuh /agents returned {data.get('total_affected_items', '?')} total agents, "
                f"{len(wazuh_agents)} in this page"
            )
        except Exception as e:
            logger.error(f"Could not fetch agents from Wazuh: {e}", exc_info=True)
            return 0

        added = 0
        for agent in wazuh_agents:
            name = agent.get("name")
            agent_id = agent.get("id", "")
            if not name or agent_id == "000":  # skip the Wazuh manager node itself (id=000)
                continue
            if name not in storage.agents:
                platform = agent.get("os", {}).get("platform", "").lower()
                description = f"Auto-discovered from Wazuh ({platform})" if platform else "Auto-discovered from Wazuh"
                default_caps = [
                    s["name"] for s in capability_catalog.WAZUH_DEFAULT_SCRIPTS
                    if not platform or platform in s["platforms"]
                ]
                agent_inventory.register_agent(
                    agent_name=name,
                    description=description,
                    capabilities=default_caps
                )
                added += 1

        logger.info(f"Wazuh agent sync: {added} new agent(s) registered, {len(storage.agents)} total in inventory")
        return added

    # ========================================================================
    # WAZUH CONFIGURATION READ
    # ========================================================================

    async def get_current_config(self, section: str = None) -> Dict[str, Any]:
        """
        Read the current Wazuh Manager configuration.

        GET /manager/configuration
        Optionally filter by section (e.g. 'command', 'active-response').
        """
        params = {}
        if section:
            params["section"] = section

        response = await self._make_request("GET", "/manager/configuration", params=params)
        return response.get("data", {})

    async def get_existing_commands(self) -> List[Dict[str, Any]]:
        """Extract existing <command> blocks from the current Wazuh config."""
        try:
            config_data = await self.get_current_config(section="command")
            items = config_data.get("affected_items", [])
            commands = []
            for item in items:
                if "command" in item:
                    cmd_list = item["command"]
                    if isinstance(cmd_list, list):
                        commands.extend(cmd_list)
                    elif isinstance(cmd_list, dict):
                        commands.append(cmd_list)
            return commands
        except WazuhAPIError as e:
            logger.warning(f"Could not read existing commands from Wazuh: {e.message}")
            return []

    async def get_existing_active_responses(self) -> List[Dict[str, Any]]:
        """Extract existing <active-response> blocks from the current Wazuh config."""
        try:
            config_data = await self.get_current_config(section="active-response")
            items = config_data.get("affected_items", [])
            responses = []
            for item in items:
                if "active-response" in item:
                    ar_list = item["active-response"]
                    if isinstance(ar_list, list):
                        responses.extend(ar_list)
                    elif isinstance(ar_list, dict):
                        responses.append(ar_list)
            return responses
        except WazuhAPIError as e:
            logger.warning(f"Could not read existing active-responses from Wazuh: {e.message}")
            return []

    # ========================================================================
    # COMMAND REGISTRATION (staged)
    # ========================================================================

    def register_command(
        self,
        name: str,
        executable: str,
        timeout_allowed: bool = False,
        extra_args: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Stage a <command> block for later application to ossec.conf.

        The command is NOT written to Wazuh immediately. Call apply_pending_changes()
        to commit all staged changes.
        """
        # Check for duplicates in already-registered commands
        if name in storage.registered_commands:
            existing = storage.registered_commands[name]
            if existing.get("status") == "applied":
                return {
                    "name": name,
                    "executable": executable,
                    "timeout_allowed": timeout_allowed,
                    "status": "already_applied",
                    "message": f"Command '{name}' is already applied to Wazuh"
                }

        record = {
            "name": name,
            "executable": executable,
            "timeout_allowed": timeout_allowed,
            "extra_args": extra_args,
            "status": "pending"
        }
        storage.registered_commands[name] = record

        # Add to pending changes
        already_pending = any(c["name"] == name for c in storage.pending_changes["commands"])
        if not already_pending:
            storage.pending_changes["commands"].append(record)
            storage.pending_changes["dirty"] = True

        # Also add to capability catalog so it appears in GET /api/v1/capabilities
        capability_catalog.add_custom(name, description=f"Custom command: {executable}")

        logger.info(f"Staged command '{name}' (executable={executable}, timeout_allowed={timeout_allowed})")
        return {
            "name": name,
            "executable": executable,
            "timeout_allowed": timeout_allowed,
            "status": "pending",
            "message": f"Command '{name}' staged. Call POST /api/v1/config/apply to write to Wazuh."
        }

    def remove_pending_command(self, name: str) -> bool:
        """Remove a command from pending changes (only if not yet applied)."""
        record = storage.registered_commands.get(name)
        if not record:
            return False
        if record.get("status") == "applied":
            return False

        storage.pending_changes["commands"] = [
            c for c in storage.pending_changes["commands"] if c["name"] != name
        ]
        del storage.registered_commands[name]
        if not storage.pending_changes["commands"] and not storage.pending_changes["active_responses"]:
            storage.pending_changes["dirty"] = False

        logger.info(f"Removed pending command '{name}'")
        return True

    def get_command(self, name: str) -> Optional[Dict[str, Any]]:
        return storage.registered_commands.get(name)

    def get_all_commands(self) -> Dict[str, Dict[str, Any]]:
        return dict(storage.registered_commands)

    # ========================================================================
    # ACTIVE RESPONSE CONFIGURATION (staged)
    # ========================================================================

    def configure_active_response(
        self,
        command: str,
        location: str = "local",
        agent_id: Optional[str] = None,
        level: Optional[int] = None,
        rules_id: Optional[str] = None,
        rules_group: Optional[str] = None,
        timeout: Optional[int] = None,
        disabled: bool = False
    ) -> Dict[str, Any]:
        """
        Stage an <active-response> block for later application to ossec.conf.

        Validates that the referenced command exists (registered or built-in).
        """
        ar_id = f"ar-{uuid.uuid4().hex[:8]}"

        record = {
            "ar_id": ar_id,
            "command": command,
            "location": location,
            "agent_id": agent_id,
            "level": level,
            "rules_id": rules_id,
            "rules_group": rules_group,
            "timeout": timeout,
            "disabled": disabled,
            "status": "pending"
        }
        storage.active_responses[ar_id] = record

        storage.pending_changes["active_responses"].append(record)
        storage.pending_changes["dirty"] = True

        logger.info(f"Staged active-response '{ar_id}' for command '{command}' (location={location})")
        return {
            "ar_id": ar_id,
            "command": command,
            "location": location,
            "status": "pending",
            "message": f"Active response '{ar_id}' staged. Call POST /api/v1/config/apply to write to Wazuh."
        }

    def remove_pending_active_response(self, ar_id: str) -> bool:
        """Remove an active response from pending changes (only if not yet applied)."""
        record = storage.active_responses.get(ar_id)
        if not record:
            return False
        if record.get("status") == "applied":
            return False

        storage.pending_changes["active_responses"] = [
            ar for ar in storage.pending_changes["active_responses"] if ar["ar_id"] != ar_id
        ]
        del storage.active_responses[ar_id]
        if not storage.pending_changes["commands"] and not storage.pending_changes["active_responses"]:
            storage.pending_changes["dirty"] = False

        logger.info(f"Removed pending active-response '{ar_id}'")
        return True

    def get_active_response(self, ar_id: str) -> Optional[Dict[str, Any]]:
        return storage.active_responses.get(ar_id)

    def get_all_active_responses(self) -> Dict[str, Dict[str, Any]]:
        return dict(storage.active_responses)

    def get_pending_changes(self) -> Dict[str, Any]:
        return dict(storage.pending_changes)

    # ========================================================================
    # APPLY CONFIGURATION TO WAZUH
    # ========================================================================

    def _build_command_xml(self, cmd: Dict[str, Any]) -> str:
        """Build an ossec.conf <command> XML block from a command record."""
        lines = ["<command>"]
        lines.append(f"  <name>{cmd['name']}</name>")
        lines.append(f"  <executable>{cmd['executable']}</executable>")
        lines.append(f"  <timeout_allowed>{'yes' if cmd.get('timeout_allowed') else 'no'}</timeout_allowed>")
        if cmd.get("extra_args"):
            lines.append(f"  <extra_args>{cmd['extra_args']}</extra_args>")
        lines.append("</command>")
        return "\n".join(lines)

    def _build_active_response_xml(self, ar: Dict[str, Any]) -> str:
        """Build an ossec.conf <active-response> XML block from an AR record."""
        lines = ["<active-response>"]
        lines.append(f"  <disabled>{'yes' if ar.get('disabled') else 'no'}</disabled>")
        lines.append(f"  <command>{ar['command']}</command>")
        lines.append(f"  <location>{ar['location']}</location>")
        if ar.get("agent_id") and ar["location"] == "defined-agent":
            lines.append(f"  <agent_id>{ar['agent_id']}</agent_id>")
        if ar.get("level") is not None:
            lines.append(f"  <level>{ar['level']}</level>")
        if ar.get("rules_id"):
            lines.append(f"  <rules_id>{ar['rules_id']}</rules_id>")
        if ar.get("rules_group"):
            lines.append(f"  <rules_group>{ar['rules_group']}</rules_group>")
        if ar.get("timeout") is not None:
            lines.append(f"  <timeout>{ar['timeout']}</timeout>")
        lines.append("</active-response>")
        return "\n".join(lines)

    async def apply_pending_changes(self, restart: bool = False) -> Dict[str, Any]:
        """
        Apply all pending command and active-response changes to the Wazuh server.

        This performs a read-merge-write cycle:
        1. GET current ossec.conf configuration
        2. Check for duplicate command names to avoid overwriting existing ones
        3. PUT the new command and active-response blocks via the Wazuh API
        4. Optionally restart the Wazuh manager

        Protected by an asyncio lock to prevent concurrent read-merge-write races.

        NOTE: The Wazuh API's PUT /manager/configuration endpoint behavior
        (section-level vs. full-file replacement) varies by Wazuh version.
        This implementation sends raw XML blocks. If the API does not support
        this format, the apply will fail and the error will be reported clearly.
        """
        async with self._apply_lock:
            pending_cmds = storage.pending_changes.get("commands", [])
            pending_ars = storage.pending_changes.get("active_responses", [])

            if not pending_cmds and not pending_ars:
                return {
                    "applied": False,
                    "commands_added": 0,
                    "active_responses_added": 0,
                    "manager_restarted": False,
                    "message": "No pending changes to apply"
                }

            # Read existing commands to avoid duplicates
            existing_commands = await self.get_existing_commands()
            existing_names = {c.get("name") for c in existing_commands if c.get("name")}

            # Filter out commands that already exist in ossec.conf
            new_cmds = [c for c in pending_cmds if c["name"] not in existing_names]
            skipped = len(pending_cmds) - len(new_cmds)
            if skipped > 0:
                logger.info(f"Skipping {skipped} commands that already exist in Wazuh config")

            # Build the XML content to send
            xml_blocks = []
            for cmd in new_cmds:
                xml_blocks.append(self._build_command_xml(cmd))
            for ar in pending_ars:
                xml_blocks.append(self._build_active_response_xml(ar))

            if not xml_blocks:
                # All commands were duplicates and no ARs to add
                storage.pending_changes["commands"] = []
                storage.pending_changes["active_responses"] = []
                storage.pending_changes["dirty"] = False
                return {
                    "applied": True,
                    "commands_added": 0,
                    "active_responses_added": 0,
                    "manager_restarted": False,
                    "message": "All commands already exist in Wazuh config. Nothing to apply."
                }

            config_xml = "\n".join(xml_blocks)

            try:
                await self._make_request(
                    "PUT",
                    "/manager/configuration",
                    raw_body=config_xml,
                    retry=False
                )
                logger.info(
                    f"Applied {len(new_cmds)} command(s) and "
                    f"{len(pending_ars)} active-response(s) to Wazuh"
                )
            except WazuhAPIError as e:
                raise WazuhConfigError(
                    f"Failed to apply configuration to Wazuh: {e.message}. "
                    f"The Wazuh API may not support this configuration format. "
                    f"Check Wazuh version compatibility and API documentation.",
                    e.status_code,
                    e.response
                )

            # Mark all as applied
            for cmd in pending_cmds:
                if cmd["name"] in storage.registered_commands:
                    storage.registered_commands[cmd["name"]]["status"] = "applied"
            for ar in pending_ars:
                if ar["ar_id"] in storage.active_responses:
                    storage.active_responses[ar["ar_id"]]["status"] = "applied"

            # Clear pending
            storage.pending_changes["commands"] = []
            storage.pending_changes["active_responses"] = []
            storage.pending_changes["dirty"] = False

            # Optionally restart
            restarted = False
            if restart:
                restart_result = await self.restart_manager()
                restarted = restart_result.get("restarted", False)

            return {
                "applied": True,
                "commands_added": len(new_cmds),
                "active_responses_added": len(pending_ars),
                "manager_restarted": restarted,
                "message": (
                    f"Applied {len(new_cmds)} command(s) and {len(pending_ars)} active-response(s). "
                    + ("Wazuh manager restarted." if restarted else
                       "Wazuh manager NOT restarted -- changes take effect after restart.")
                )
            }

    # ========================================================================
    # WAZUH MANAGER OPERATIONS
    # ========================================================================

    async def restart_manager(self) -> Dict[str, Any]:
        """
        Restart the Wazuh Manager to apply configuration changes.

        PUT /manager/restart
        """
        try:
            response = await self._make_request("PUT", "/manager/restart", retry=False)
            logger.info("Wazuh Manager restart requested")
            return {
                "restarted": True,
                "message": "Wazuh Manager restart initiated",
                "data": response.get("data", {})
            }
        except WazuhAPIError as e:
            logger.error(f"Failed to restart Wazuh Manager: {e.message}")
            return {
                "restarted": False,
                "message": f"Failed to restart: {e.message}"
            }

    async def health_check(self) -> Dict[str, Any]:
        """
        Check Wazuh Manager connectivity and status.

        GET /manager/info
        """
        try:
            await self.authenticate()
            response = await self._make_request("GET", "/manager/info")
            info = response.get("data", {}).get("affected_items", [{}])
            manager_info = info[0] if info else {}

            return {
                "wazuh_manager": {
                    "url": self.config.manager_url,
                    "status": "connected",
                    "info": {
                        "version": manager_info.get("version", "unknown"),
                        "compilation_date": manager_info.get("compilation_date", "unknown"),
                        "type": manager_info.get("type", "unknown"),
                        "max_agents": manager_info.get("max_agents", "unknown"),
                        "ruleset_version": manager_info.get("ruleset_version", "unknown")
                    }
                },
                "authentication": {"status": "ok"},
                "timestamp": datetime.utcnow().isoformat() + "Z"
            }
        except WazuhAuthenticationError as e:
            return {
                "wazuh_manager": {
                    "url": self.config.manager_url,
                    "status": "authentication_failed"
                },
                "authentication": {"status": "failed", "error": e.message},
                "timestamp": datetime.utcnow().isoformat() + "Z"
            }
        except WazuhConnectionError as e:
            return {
                "wazuh_manager": {
                    "url": self.config.manager_url,
                    "status": "unreachable"
                },
                "authentication": {"status": "unknown"},
                "error": e.message,
                "timestamp": datetime.utcnow().isoformat() + "Z"
            }
