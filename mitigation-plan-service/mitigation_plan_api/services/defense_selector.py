import logging
from typing import List, Dict, Tuple

logger = logging.getLogger(__name__)


# ── Category weights by severity level ─────────────────────────────────────

CATEGORY_WEIGHTS = {
    "critical": {"restore": 1.0, "evict": 0.9, "isolate": 0.7, "harden": 0.4},
    "high":     {"restore": 0.5, "evict": 0.9, "isolate": 0.8, "harden": 0.5},
    "medium":   {"restore": 0.2, "evict": 0.4, "isolate": 0.8, "harden": 0.7},
    "low":      {"restore": 0.1, "evict": 0.2, "isolate": 0.4, "harden": 0.9},
}


# ── Engine ──────────────────────────────────────────────────────────────────

class DeterministicDefenseSelector:

    def __init__(self, ontology_manager):
        self.ontology_manager = ontology_manager
        self._defense_metadata: Dict[str, Dict[str, str]] = {}
        self._attack_to_defenses: Dict[str, List[str]] = {}
        self._load_from_ontology()
        logger.info("Deterministic defense selector initialized")

    def _load_from_ontology(self) -> None:
        defenses = self.ontology_manager.get_all_defenses()
        for def_id, data in defenses.items():
            self._defense_metadata[def_id] = {
                "name": data.get("name", def_id),
                "category": data.get("category", "harden").capitalize(),
            }
        logger.info(f"Loaded {len(defenses)} defenses")

        mappings = self.ontology_manager.get_all_mappings()
        self._attack_to_defenses = {}
        for def_id, atk_id in mappings:
            self._attack_to_defenses.setdefault(atk_id, []).append(def_id)
        logger.info(f"Loaded {len(mappings)} defense-attack mappings")

    def reload(self) -> None:
        self._defense_metadata.clear()
        self._attack_to_defenses.clear()
        self._load_from_ontology()

    # ── Defense selection ───────────────────────────────────────────────

    def select_defenses(
        self,
        attack_id: str,
        severity: float,
    ) -> List[Tuple[str, float]]:
        candidates = self._find_candidate_defenses(attack_id)
        if not candidates:
            logger.warning(f"No defenses found for attack {attack_id}")
            return []

        logger.info(f"Found {len(candidates)} candidate defenses for {attack_id}")
        scored = self._score_defenses(candidates, severity)
        scored.sort(key=lambda x: x[1], reverse=True)
        return scored

    def _find_candidate_defenses(self, attack_id: str) -> List[str]:
        defenses = set()
        if attack_id in self._attack_to_defenses:
            defenses.update(self._attack_to_defenses[attack_id])
        for atk_id, def_list in self._attack_to_defenses.items():
            if "." in atk_id and atk_id.startswith(attack_id + "."):
                defenses.update(def_list)
            elif "." in attack_id and attack_id.startswith(atk_id + "."):
                defenses.update(def_list)
        return list(defenses)

    def _get_severity_level(self, severity: float) -> str:
        if severity >= 9.0:
            return "critical"
        if severity >= 7.0:
            return "high"
        if severity >= 4.0:
            return "medium"
        return "low"

    def _score_defenses(
        self,
        defense_ids: List[str],
        severity: float,
    ) -> List[Tuple[str, float]]:
        severity_level = self._get_severity_level(severity)
        weights = CATEGORY_WEIGHTS[severity_level]

        scored = []
        for def_id in defense_ids:
            meta = self._defense_metadata.get(def_id, {"category": "Harden"})
            category = meta["category"].lower()
            score = weights.get(category, 0.5)
            if score > 0.0:
                scored.append((def_id, round(score, 3)))

        logger.info(f"Scored {len(scored)} defenses for severity={severity_level}")
        return scored

    # ── Metadata helpers ────────────────────────────────────────────────

    def get_defense_priority(self, defense_id: str, severity: float) -> int:
        category = self._defense_metadata.get(defense_id, {}).get("category", "Harden").lower()
        if severity >= 9.0 and category == "restore":
            return 10
        if severity >= 9.0 and category == "evict":
            return 9
        if severity >= 7.0 and category == "evict":
            return 8
        if severity >= 7.0 and category == "isolate":
            return 7
        if severity >= 4.0 and category == "isolate":
            return 6
        return 5

    def check_requires_approval(self, defense_id: str, auto_execute: bool) -> bool:
        if auto_execute:
            return False
        category = self._defense_metadata.get(defense_id, {}).get("category", "Harden").lower()
        return category in ("evict", "restore")

    def get_defense_metadata(self, defense_id: str) -> Dict[str, str]:
        return self._defense_metadata.get(defense_id, {"name": defense_id, "category": "Harden"})
