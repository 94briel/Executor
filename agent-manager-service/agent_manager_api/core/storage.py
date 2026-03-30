from typing import Dict, Any

# Agent inventory: agent_name -> record
agents: Dict[str, Dict[str, Any]] = {}

# Registered commands: command_name -> record
registered_commands: Dict[str, Dict[str, Any]] = {}

# Active response rules: ar_id -> record
active_responses: Dict[str, Dict[str, Any]] = {}

# Tier configurations: tier_name -> config
tiers: Dict[str, Dict[str, Any]] = {}

# Tracks pending config changes not yet applied to Wazuh
pending_changes: Dict[str, Any] = {"commands": [], "active_responses": [], "dirty": False}
