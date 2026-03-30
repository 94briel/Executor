import logging
from typing import List, Dict, Any, Optional, Tuple
from dataclasses import dataclass, field
from enum import Enum

from problog.program import PrologString
from problog import get_evaluatable

logger = logging.getLogger(__name__)


# ── Evidence helpers ────────────────────────────────────────────────────────

class ConfidenceLevel(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class AlertEvidence:
    alert_id: str
    attack_id: str
    detection_confidence: float = 0.5
    correlated_alert_count: int = 0
    rule_false_positive_rate: Optional[float] = None
    asset_criticality: str = "medium"
    is_expected_time: bool = True
    baseline_deviation_score: float = 0.0

    def get_confidence_level(self) -> ConfidenceLevel:
        if self.detection_confidence >= 0.8:
            return ConfidenceLevel.HIGH
        if self.detection_confidence >= 0.5:
            return ConfidenceLevel.MEDIUM
        return ConfidenceLevel.LOW


@dataclass
class ThreatAssessment:
    alert_id: str
    threat_probability: float
    assessment: str
    contributing_factors: Dict[str, Any] = field(default_factory=dict)


# ── ProbLog inference ───────────────────────────────────────────────────────

def _evaluate_problog(program_str: str) -> Dict[str, float]:
    program = PrologString(program_str)
    evaluatable = get_evaluatable().create_from(program)
    results = evaluatable.evaluate()
    output = {}
    for query, prob in results.items():
        output[str(query)] = float(prob)
    logger.debug(f"ProbLog results: {output}")
    return output


# ── Engine ──────────────────────────────────────────────────────────────────

class ProbLogMitigationEngine:

    def __init__(self, ontology_manager):
        self.ontology_manager = ontology_manager
        self._defense_metadata: Dict[str, Dict[str, str]] = {}
        self._attack_to_defenses: Dict[str, List[str]] = {}
        self._load_from_ontology()
        logger.info("ProbLog engine initialized (exact inference with DSharp)")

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

    # ── Threat assessment ───────────────────────────────────────────────

    def assess_threat(self, alert_id: str, evidence: AlertEvidence) -> ThreatAssessment:
        confidence_level = evidence.get_confidence_level().value

        lines = ["% Threat assessment", ""]

        if confidence_level == "high":
            lines.append("0.85::threat_real; 0.10::threat_uncertain; 0.05::threat_fp.")
        elif confidence_level == "medium":
            lines.append("0.50::threat_real; 0.35::threat_uncertain; 0.15::threat_fp.")
        else:
            lines.append("0.20::threat_real; 0.30::threat_uncertain; 0.50::threat_fp.")

        if evidence.correlated_alert_count > 0:
            lines.append("0.90::correlation_boost.")
        if evidence.asset_criticality == "critical":
            lines.append("0.85::asset_boost.")
        elif evidence.asset_criticality == "high":
            lines.append("0.70::asset_boost.")

        lines.extend(["", "real_threat :- threat_real."])
        if evidence.correlated_alert_count > 0:
            lines.append("real_threat :- correlation_boost, threat_uncertain.")
        if evidence.asset_criticality in ("high", "critical"):
            lines.append("real_threat :- asset_boost, threat_uncertain.")

        lines.extend([
            "",
            "query(real_threat).",
            "query(threat_real).",
            "query(threat_uncertain).",
            "query(threat_fp).",
        ])

        results = _evaluate_problog("\n".join(lines))
        threat_prob = results.get("real_threat", 0.0)

        if threat_prob >= 0.7:
            assessment_str = "likely_real"
        elif threat_prob >= 0.4:
            assessment_str = "uncertain"
        else:
            assessment_str = "likely_false_positive"

        return ThreatAssessment(
            alert_id=alert_id,
            threat_probability=round(threat_prob, 3),
            assessment=assessment_str,
            contributing_factors={
                "detection_confidence": evidence.detection_confidence,
                "confidence_level": confidence_level,
                "correlated_alerts": evidence.correlated_alert_count,
                "asset_criticality": evidence.asset_criticality,
                "problog_results": {k: round(v, 4) for k, v in results.items()},
            },
        )

    # ── Defense selection ───────────────────────────────────────────────

    def select_defenses(
        self,
        attack_id: str,
        severity: float,
        auto_execute: bool = False,
        evidence: AlertEvidence = None,
    ) -> List[Tuple[str, float]]:
        candidates = self._find_candidate_defenses(attack_id)
        if not candidates:
            logger.warning(f"No defenses found for attack {attack_id}")
            return []

        logger.info(f"Found {len(candidates)} candidate defenses for {attack_id}")
        probs = self._compute_defense_probabilities(candidates, attack_id, severity)
        probs.sort(key=lambda x: x[1], reverse=True)
        return probs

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

    def _compute_defense_probabilities(
        self,
        defense_ids: List[str],
        attack_id: str,
        severity: float,
    ) -> List[Tuple[str, float]]:
        severity_level = self._get_severity_level(severity)

        lines = [
            f"% Defense effectiveness for {attack_id} (severity: {severity_level})",
            "",
        ]

        if severity_level == "critical":
            lines.append(
                "0.40::response_restore; 0.35::response_evict; "
                "0.20::response_isolate; 0.05::response_harden."
            )
        elif severity_level == "high":
            lines.append(
                "0.10::response_restore; 0.45::response_evict; "
                "0.35::response_isolate; 0.10::response_harden."
            )
        elif severity_level == "medium":
            lines.append(
                "0.05::response_restore; 0.15::response_evict; "
                "0.50::response_isolate; 0.30::response_harden."
            )
        else:
            lines.append(
                "0.00::response_restore; 0.05::response_evict; "
                "0.25::response_isolate; 0.70::response_harden."
            )

        lines.append("")

        for def_id in defense_ids:
            meta = self._defense_metadata.get(def_id, {"category": "Harden"})
            category = meta["category"].lower()
            safe = def_id.replace("-", "_").lower()

            lines.append(f"0.95::defends_{safe}.")
            lines.append(f"effective_{safe} :- defends_{safe}, response_{category}.")

            if category == "evict":
                lines.append(f"0.80::partial_{safe} :- defends_{safe}, response_isolate.")
                lines.append(f"0.85::partial_{safe} :- defends_{safe}, response_restore.")
            elif category == "isolate":
                lines.append(f"0.80::partial_{safe} :- defends_{safe}, response_evict.")
                lines.append(f"0.75::partial_{safe} :- defends_{safe}, response_harden.")
            elif category == "harden":
                lines.append(f"0.70::partial_{safe} :- defends_{safe}, response_isolate.")
            elif category == "restore":
                lines.append(f"0.85::partial_{safe} :- defends_{safe}, response_evict.")

            lines.append(f"effective_{safe} :- partial_{safe}.")
            lines.append(f"query(effective_{safe}).")
            lines.append("")

        results = _evaluate_problog("\n".join(lines))

        defense_probs = []
        for def_id in defense_ids:
            safe = def_id.replace("-", "_").lower()
            prob = results.get(f"effective_{safe}", 0.0)
            if prob > 0.0:
                defense_probs.append((def_id, round(prob, 3)))

        logger.info(f"ProbLog computed {len(defense_probs)} defense probabilities")
        return defense_probs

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
