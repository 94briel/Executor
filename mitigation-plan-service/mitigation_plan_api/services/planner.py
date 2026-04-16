import json
import logging
import os
import uuid
from datetime import datetime, timezone
from typing import List, Dict, Any

from mitigation_plan_api.services.ontology_manager import D3FENDOntologyManager
from mitigation_plan_api.services.defense_selector import DeterministicDefenseSelector
from mitigation_plan_api.schemas.mitigation_plan_dto import get_cvss_severity
from mitigation_plan_api.core.storage import mitigation_plans

logger = logging.getLogger(__name__)


def _load_executable_techniques() -> set:
    path = os.getenv("WAZUH_COMMANDS_CONFIG", "/app/data/wazuh_commands.json")
    try:
        with open(path) as f:
            return set(json.load(f).get("technique_commands", {}).keys())
    except FileNotFoundError:
        logger.warning(f"wazuh_commands.json not found at {path}; executable filter disabled")
        return set()


class D3FENDPlanner:

    def __init__(
        self,
        ontology_manager: D3FENDOntologyManager,
        engine: DeterministicDefenseSelector,
    ):
        self.ontology_manager = ontology_manager
        self.engine = engine

    # ── Defense selection ───────────────────────────────────────────────

    def select_defenses(
        self,
        attack_id: str,
        severity: float = 7.0,
        auto_execute: bool = False,
        max_defenses: int = 5,
    ) -> List[Dict[str, Any]]:
        logger.info(f"Selecting defenses for {attack_id} (severity={severity})")

        defense_scores = self.engine.select_defenses(attack_id, severity)
        logger.info(f"Defense selection returned {len(defense_scores)} defenses")

        result = []
        for def_id, score in defense_scores:
            meta = self.engine.get_defense_metadata(def_id)
            priority = self.engine.get_defense_priority(def_id, severity)
            result.append({
                "technique_id": def_id,
                "name": meta.get("name", def_id),
                "category": meta.get("category", "Harden"),
                "priority": priority,
                "requires_approval": self.engine.check_requires_approval(def_id, auto_execute),
                "source": "d3fend_ontology",
                "effectiveness": 75 + (priority - 5) * 3,
                "score": score,
            })

        return sorted(
            result, key=lambda x: (x["priority"], x["score"]), reverse=True,
        )[:max_defenses]

    # ── Full plan generation ────────────────────────────────────────────

    def generate_plan(
        self,
        attack_id: str,
        severity: float,
        auto_execute: bool = False,
        max_defenses: int = 5,
        excluded_categories: List[str] = None,
    ) -> Dict[str, Any]:
        info = self.get_attack_info(attack_id)

        defenses = self.select_defenses(
            attack_id=attack_id,
            severity=severity,
            auto_execute=auto_execute,
            max_defenses=max_defenses,
        )

        if excluded_categories:
            defenses = [
                d for d in defenses if d["category"] not in excluded_categories
            ]

        playbook_ready = [
            {
                "technique_id": d["technique_id"],
                "name": d["name"],
                "category": d["category"],
                "description": None,
            }
            for d in defenses
        ]

        executable_techniques = _load_executable_techniques()
        if executable_techniques:
            before = len(playbook_ready)
            playbook_ready = [
                d for d in playbook_ready if d["technique_id"] in executable_techniques
            ]
            logger.info(
                f"Executable-defense filter: {before} -> {len(playbook_ready)} "
                f"(techniques kept: {[d['technique_id'] for d in playbook_ready]})"
            )

        now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        plan_id = f"playbook--{uuid.uuid4()}"

        plan = {
            "id": plan_id,
            "name": f"Mitigation Plan for {info['name']} ({attack_id})",
            "created": now,
            "modified": now,
            "playbook_types": ["mitigation", "prevention"],
            "created_by": "identity--mitigation-plan-service",
            "severity": severity,
            "severity_level": get_cvss_severity(severity).value,
            "defenses": defenses,
            "playbook_ready_defenses": playbook_ready,
        }

        mitigation_plans[plan_id] = plan
        return plan

    # ── Helpers ─────────────────────────────────────────────────────────

    def get_attack_info(self, attack_id: str) -> Dict[str, str]:
        attacks = self.ontology_manager.get_all_attacks()
        name = attacks.get(attack_id, {}).get("name", f"ATT&CK {attack_id}")
        return {
            "attack_id": attack_id,
            "name": name,
            "uri": f"https://attack.mitre.org/techniques/{attack_id.replace('.', '/')}/",
        }

    def get_ontology_stats(self) -> Dict[str, Any]:
        return self.ontology_manager.get_statistics()

    def reload_ontology(self) -> Dict[str, Any]:
        self.ontology_manager.reload()
        self.engine.reload()
        return self.ontology_manager.get_statistics()
