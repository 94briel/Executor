"""
Lightweight async Wazuh client for the Mitigation Plan Service.

Queries the Wazuh Manager API (JWT auth) and the Wazuh Indexer (OpenSearch)
to enrich alert evidence before ProbLog inference.

Evidence computed:
  - consecutive_failures: count of single-login-fail alerts (rule 110020)
    for a given source IP within a rolling time window.
  - attempt_rate: consecutive_failures / elapsed minutes since earliest alert.
  - source_is_external: True when the IP is not RFC 1918 / RFC 6598.
  - is_off_hours: True when the alert timestamp falls outside business hours.
"""

import asyncio
import ipaddress
import logging
import os
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import httpx

logger = logging.getLogger(__name__)


# ── Private / reserved IP networks ────────────────────────────────────────────

_PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),    # CGNAT (RFC 6598)
    ipaddress.ip_network("127.0.0.0/8"),      # loopback
    ipaddress.ip_network("169.254.0.0/16"),   # link-local
    ipaddress.ip_network("::1/128"),           # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),          # IPv6 ULA
    ipaddress.ip_network("fe80::/10"),         # IPv6 link-local
]

# ── Business-hours configuration ──────────────────────────────────────────────

BUSINESS_HOURS_START = int(os.getenv("BUSINESS_HOURS_START", "8"))
BUSINESS_HOURS_END = int(os.getenv("BUSINESS_HOURS_END", "18"))


# ── Exceptions ────────────────────────────────────────────────────────────────

class WazuhClientError(Exception):
    """Base error for Wazuh client operations."""

    def __init__(self, message: str, status_code: int = 0, detail: str = ""):
        super().__init__(message)
        self.status_code = status_code
        self.detail = detail


class WazuhAuthenticationError(WazuhClientError):
    """Raised when JWT authentication fails."""


class WazuhIndexerError(WazuhClientError):
    """Raised when an OpenSearch query against the Wazuh Indexer fails."""


# ── Client ────────────────────────────────────────────────────────────────────

class WazuhClient:
    """
    Async client for the Wazuh Manager API and Wazuh Indexer (OpenSearch).

    Manager API (port 55000):
        JWT auth via POST /security/user/authenticate.
        Used for agent lookups and health checks.

    Wazuh Indexer (port 9200):
        Basic-auth OpenSearch queries against the ``wazuh-alerts-*`` index.
        Used to count recent alerts by rule ID + source IP, which feeds the
        ``consecutive_failures`` and ``attempt_rate`` evidence variables.
    """

    # Single-login-fail rule whose count drives the brute-force evidence
    SINGLE_FAIL_RULE_ID = os.getenv("WAZUH_SINGLE_FAIL_RULE_ID", "110020")

    # Default rolling window (minutes) for counting recent alerts
    DEFAULT_WINDOW_MINUTES = int(os.getenv("WAZUH_ALERT_WINDOW_MINUTES", "5"))

    def __init__(
        self,
        manager_url: Optional[str] = None,
        api_user: Optional[str] = None,
        api_password: Optional[str] = None,
        indexer_url: Optional[str] = None,
        indexer_user: Optional[str] = None,
        indexer_password: Optional[str] = None,
        verify_ssl: bool = False,
    ):
        self.manager_url = (
            manager_url or os.getenv("WAZUH_MANAGER_URL", "")
        ).rstrip("/")
        self.api_user = api_user or os.getenv("WAZUH_API_USER", "wazuh-wui")
        self.api_password = api_password or os.getenv("WAZUH_API_PASSWORD", "")

        self.indexer_url = (
            indexer_url or os.getenv("WAZUH_INDEXER_URL", "")
        ).rstrip("/")
        self.indexer_user = (
            indexer_user
            or os.getenv("WAZUH_INDEXER_USER")
            or self.api_user
        )
        self.indexer_password = (
            indexer_password
            or os.getenv("WAZUH_INDEXER_PASSWORD")
            or self.api_password
        )

        self.verify_ssl = verify_ssl

        # JWT state
        self._token: Optional[str] = None
        self._token_expiry: float = 0.0
        self._auth_lock = asyncio.Lock()

        # Lazy-initialized HTTP clients (one per backend)
        self._manager_client: Optional[httpx.AsyncClient] = None
        self._indexer_client: Optional[httpx.AsyncClient] = None

    # ── Connection lifecycle ──────────────────────────────────────────

    def _get_manager_client(self) -> httpx.AsyncClient:
        if self._manager_client is None or self._manager_client.is_closed:
            self._manager_client = httpx.AsyncClient(
                verify=self.verify_ssl,
                timeout=httpx.Timeout(30.0, connect=10.0, read=30.0, write=10.0),
                limits=httpx.Limits(
                    max_keepalive_connections=3,
                    max_connections=5,
                    keepalive_expiry=30.0,
                ),
            )
        return self._manager_client

    def _get_indexer_client(self) -> httpx.AsyncClient:
        if self._indexer_client is None or self._indexer_client.is_closed:
            self._indexer_client = httpx.AsyncClient(
                verify=self.verify_ssl,
                timeout=httpx.Timeout(30.0, connect=10.0, read=30.0, write=10.0),
                limits=httpx.Limits(
                    max_keepalive_connections=3,
                    max_connections=5,
                    keepalive_expiry=30.0,
                ),
            )
        return self._indexer_client

    async def close(self) -> None:
        for client in (self._manager_client, self._indexer_client):
            if client and not client.is_closed:
                await client.aclose()
        self._manager_client = None
        self._indexer_client = None

    async def __aenter__(self) -> "WazuhClient":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()

    # ── JWT authentication (Manager API) ──────────────────────────────

    async def _authenticate(self) -> None:
        """Obtain a JWT token from the Wazuh Manager API."""
        if not self.manager_url:
            raise WazuhAuthenticationError(
                "WAZUH_MANAGER_URL is not configured", status_code=0,
            )

        client = self._get_manager_client()
        url = f"{self.manager_url}/security/user/authenticate"

        try:
            resp = await client.post(
                url,
                auth=(self.api_user, self.api_password),
                headers={"Content-Type": "application/json"},
            )
        except httpx.ConnectError as exc:
            raise WazuhAuthenticationError(
                f"Cannot connect to Wazuh Manager at {self.manager_url}: {exc}",
            ) from exc

        if resp.status_code == 401:
            raise WazuhAuthenticationError(
                "Invalid Wazuh API credentials",
                status_code=401,
                detail=resp.text,
            )
        if resp.status_code != 200:
            raise WazuhAuthenticationError(
                f"Wazuh auth returned HTTP {resp.status_code}",
                status_code=resp.status_code,
                detail=resp.text,
            )

        data = resp.json()
        token = data.get("data", {}).get("token", "")
        if not token:
            raise WazuhAuthenticationError(
                "Authentication response contained no token",
                detail=str(data),
            )

        self._token = token
        # Wazuh tokens last 900 s; refresh proactively at 600 s
        self._token_expiry = time.monotonic() + 600
        logger.debug("Wazuh Manager: JWT acquired (expires in ~600 s)")

    async def _ensure_authenticated(self) -> None:
        """Re-authenticate only when the current token is expired or absent."""
        if self._token and time.monotonic() < self._token_expiry:
            return
        async with self._auth_lock:
            # Double-check after acquiring the lock
            if self._token and time.monotonic() < self._token_expiry:
                return
            await self._authenticate()

    # ── Generic Manager API request ───────────────────────────────────

    async def _manager_request(
        self,
        method: str,
        endpoint: str,
        params: Optional[Dict[str, Any]] = None,
        json_data: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Send an authenticated request to the Wazuh Manager REST API."""
        await self._ensure_authenticated()
        client = self._get_manager_client()
        url = f"{self.manager_url}{endpoint}"
        headers = {"Authorization": f"Bearer {self._token}"}

        resp = await client.request(
            method, url, headers=headers, params=params, json=json_data,
        )

        # Transparent token-refresh on 401
        if resp.status_code == 401:
            self._token = None
            await self._ensure_authenticated()
            headers["Authorization"] = f"Bearer {self._token}"
            resp = await client.request(
                method, url, headers=headers, params=params, json=json_data,
            )

        if resp.status_code >= 400:
            raise WazuhClientError(
                f"Manager API {method} {endpoint} → HTTP {resp.status_code}",
                status_code=resp.status_code,
                detail=resp.text,
            )
        return resp.json()

    # ── Indexer (OpenSearch) queries ───────────────────────────────────

    async def _indexer_search(
        self,
        index: str,
        body: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Execute a search query against the Wazuh Indexer."""
        if not self.indexer_url:
            raise WazuhIndexerError(
                "WAZUH_INDEXER_URL is not configured — alert queries disabled",
            )

        client = self._get_indexer_client()
        url = f"{self.indexer_url}/{index}/_search"

        try:
            resp = await client.post(
                url,
                json=body,
                auth=(self.indexer_user, self.indexer_password),
                headers={"Content-Type": "application/json"},
            )
        except httpx.ConnectError as exc:
            raise WazuhIndexerError(
                f"Cannot connect to Wazuh Indexer at {self.indexer_url}: {exc}",
            ) from exc

        if resp.status_code >= 400:
            raise WazuhIndexerError(
                f"Indexer search on {index} → HTTP {resp.status_code}",
                status_code=resp.status_code,
                detail=resp.text,
            )
        return resp.json()

    # ── Alert counting ────────────────────────────────────────────────

    async def count_recent_alerts(
        self,
        rule_id: str,
        client_ip: str,
        window_minutes: int = DEFAULT_WINDOW_MINUTES,
    ) -> int:
        """
        Count alerts matching *rule_id* + *client_ip* within the last
        *window_minutes* in the ``wazuh-alerts-*`` index.
        """
        body = {
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"rule.id": rule_id}},
                        {"term": {"data.client_ip": client_ip}},
                        {
                            "range": {
                                "timestamp": {
                                    "gte": f"now-{window_minutes}m",
                                },
                            },
                        },
                    ],
                },
            },
            "size": 0,
            "track_total_hits": True,
        }
        try:
            result = await self._indexer_search("wazuh-alerts-*", body)
            count = result["hits"]["total"]["value"]
            logger.info(
                "Alert count: rule=%s ip=%s window=%dm → %d",
                rule_id, client_ip, window_minutes, count,
            )
            return count
        except WazuhIndexerError as exc:
            logger.error("count_recent_alerts failed: %s", exc)
            raise

    async def get_earliest_alert_timestamp(
        self,
        rule_id: str,
        client_ip: str,
        window_minutes: int = DEFAULT_WINDOW_MINUTES,
    ) -> Optional[str]:
        """
        Return the ISO-8601 timestamp of the earliest alert matching
        *rule_id* + *client_ip* in the window, or ``None``.
        """
        body = {
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"rule.id": rule_id}},
                        {"term": {"data.client_ip": client_ip}},
                        {
                            "range": {
                                "timestamp": {
                                    "gte": f"now-{window_minutes}m",
                                },
                            },
                        },
                    ],
                },
            },
            "size": 1,
            "sort": [{"timestamp": {"order": "asc"}}],
            "_source": ["timestamp"],
            "track_total_hits": False,
        }
        try:
            result = await self._indexer_search("wazuh-alerts-*", body)
            hits = result.get("hits", {}).get("hits", [])
            if hits:
                return hits[0]["_source"]["timestamp"]
        except WazuhIndexerError as exc:
            logger.error("get_earliest_alert_timestamp failed: %s", exc)
            raise
        return None

    # ── High-level evidence enrichment ────────────────────────────────

    async def compute_brute_force_evidence(
        self,
        client_ip: str,
        alert_timestamp: str,
        window_minutes: int = DEFAULT_WINDOW_MINUTES,
    ) -> Dict[str, Any]:
        """
        Query the Wazuh Indexer and compute all brute-force evidence
        variables for ProbLog.

        Returns a dict with:
          - consecutive_failures (int)
          - attempt_rate         (float — attempts per minute)
          - is_off_hours         (bool)
          - source_is_external   (bool)
        """
        # Run the two indexer queries concurrently
        count_coro = self.count_recent_alerts(
            rule_id=self.SINGLE_FAIL_RULE_ID,
            client_ip=client_ip,
            window_minutes=window_minutes,
        )
        earliest_coro = self.get_earliest_alert_timestamp(
            rule_id=self.SINGLE_FAIL_RULE_ID,
            client_ip=client_ip,
            window_minutes=window_minutes,
        )

        consecutive_failures, earliest_ts = await asyncio.gather(
            count_coro, earliest_coro,
        )

        # ── Attempt rate ──────────────────────────────────────────────
        attempt_rate = self._compute_rate(
            consecutive_failures, earliest_ts, window_minutes,
        )

        # ── Static checks (no network call) ──────────────────────────
        source_is_external = self.is_external_ip(client_ip)
        is_off_hours = self.is_off_hours(alert_timestamp)

        evidence = {
            "consecutive_failures": consecutive_failures,
            "attempt_rate": attempt_rate,
            "is_off_hours": is_off_hours,
            "source_is_external": source_is_external,
        }
        logger.info("Brute-force evidence for %s: %s", client_ip, evidence)
        return evidence

    # ── Manager API convenience methods ───────────────────────────────

    async def get_agent_by_name(self, name: str) -> Optional[Dict[str, Any]]:
        """Look up a Wazuh agent by its registered name."""
        data = await self._manager_request(
            "GET", "/agents", params={"name": name, "select": "id,name,ip,status"},
        )
        items = data.get("data", {}).get("affected_items", [])
        return items[0] if items else None

    async def health_check(self) -> Dict[str, Any]:
        """Ping the Wazuh Manager for connectivity validation."""
        data = await self._manager_request("GET", "/manager/info")
        return data.get("data", {})

    # ── Pure helpers (no I/O) ─────────────────────────────────────────

    @staticmethod
    def _compute_rate(
        count: int,
        earliest_ts: Optional[str],
        window_minutes: int,
    ) -> float:
        """Derive attempts-per-minute from a count and the earliest timestamp."""
        if count <= 0:
            return 0.0

        if earliest_ts is not None:
            try:
                earliest = datetime.fromisoformat(
                    earliest_ts.replace("Z", "+00:00"),
                )
                now = datetime.now(timezone.utc)
                elapsed = (now - earliest).total_seconds() / 60.0
                if elapsed >= 0.1:
                    return round(count / elapsed, 2)
            except (ValueError, TypeError):
                pass

        # Fallback: spread evenly over the full window
        return round(count / window_minutes, 2)

    @staticmethod
    def is_external_ip(ip_str: str) -> bool:
        """Return True when *ip_str* is not in any private/reserved range."""
        try:
            addr = ipaddress.ip_address(ip_str)
            return not any(addr in net for net in _PRIVATE_NETWORKS)
        except ValueError:
            # Unparseable → treat as external (conservative)
            logger.warning("Invalid IP address: %s", ip_str)
            return True

    @staticmethod
    def is_off_hours(timestamp_str: str) -> bool:
        """Return True when the timestamp falls outside business hours."""
        try:
            ts = datetime.fromisoformat(
                timestamp_str.replace("Z", "+00:00"),
            )
            # Weekend
            if ts.weekday() >= 5:
                return True
            # Outside configured hours
            return (
                ts.hour < BUSINESS_HOURS_START or ts.hour >= BUSINESS_HOURS_END
            )
        except (ValueError, TypeError, AttributeError):
            logger.warning("Could not parse timestamp: %s", timestamp_str)
            return False
