import logging
import uuid
from datetime import datetime
from typing import List, Dict, Optional, Any

from mitigation_plan_api.services.ontology_manager import D3FENDOntologyManager
from mitigation_plan_api.services.problog_engine import (
    ProbLogMitigationEngine,
    AlertEvidence,
)
from mitigation_plan_api.core.storage import mitigation_plans

logger = logging.getLogger(__name__)

DEFAULT_DEFENSE_THRESHOLD = 0.5


class D3FENDPlanner:

    def __init__(
        self,
        ontology_manager: D3FENDOntologyManager,
        engine: ProbLogMitigationEngine,
    ):
        self.ontology_manager = ontology_manager
        self.engine = engine

    # ── Threat assessment ───────────────────────────────────────────────

    def assess_threat(
        self,
        alert_id: str,
        attack_id: str,
        detection_confidence: float = 0.5,
        correlated_alert_count: int = 0,
        rule_false_positive_rate: Optional[float] = None,
        asset_criticality: str = "medium",
        is_expected_time: bool = True,
        baseline_deviation_score: float = 0.0,
    ):
        evidence = AlertEvidence(
            alert_id=alert_id,
            attack_id=attack_id,
            detection_confidence=detection_confidence,
            correlated_alert_count=correlated_alert_count,
            rule_false_positive_rate=rule_false_positive_rate,
            asset_criticality=asset_criticality,
            is_expected_time=is_expected_time,
            baseline_deviation_score=baseline_deviation_score,
        )
        return self.engine.assess_threat(alert_id, evidence)

    # ── Defense selection ───────────────────────────────────────────────

    def select_defenses(
        self,
        attack_id: str,
        severity: float = 7.0,
        auto_execute: bool = False,
        max_defenses: int = 5,
        evidence: AlertEvidence = None,
        probability_threshold: float = DEFAULT_DEFENSE_THRESHOLD,
    ) -> List[Dict[str, Any]]:
        logger.info(f"Selecting defenses for {attack_id} (severity={severity})")

        if evidence is None:
            evidence = AlertEvidence(
                alert_id=f"alert_{attack_id}_{uuid.uuid4().hex[:8]}",
                attack_id=attack_id,
                detection_confidence=0.7,
            )

        threat = self.engine.assess_threat(evidence.alert_id, evidence)
        logger.info(f"Threat assessment: P={threat.threat_probability:.3f}")

        defense_probs = self.engine.select_defenses(
            attack_id, severity, auto_execute, evidence,
        )
        logger.info(f"Defense selection returned {len(defense_probs)} defenses")

        result = []
        for def_id, prob in defense_probs:
            if prob < probability_threshold:
                continue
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
                "probability": prob,
                "threat_assessment": {
                    "probability": threat.threat_probability,
                    "assessment": threat.assessment,
                },
            })

        return sorted(
            result, key=lambda x: (x["priority"], x["probability"]), reverse=True,
        )[:max_defenses]

    # ── Full plan generation ────────────────────────────────────────────

    def generate_plan(
        self,
        attack_id: str,
        severity: float,
        auto_execute: bool = False,
        max_defenses: int = 5,
        excluded_categories: List[str] = None,
        evidence: AlertEvidence = None,
        probability_threshold: float = DEFAULT_DEFENSE_THRESHOLD,
    ) -> Dict[str, Any]:
        info = self.get_attack_info(attack_id)

        defenses = self.select_defenses(
            attack_id=attack_id,
            severity=severity,
            auto_execute=auto_execute,
            max_defenses=max_defenses,
            evidence=evidence,
            probability_threshold=probability_threshold,
        )

        if excluded_categories:
            defenses = [
                d for d in defenses if d["category"] not in excluded_categories
            ]

        # Build threat assessment response from first defense (if available)
        threat_assessment = None
        if defenses and "threat_assessment" in defenses[0]:
            ta = defenses[0]["threat_assessment"]
            threat_assessment = {
                "alert_id": evidence.alert_id if evidence else f"alert_{attack_id}",
                "attack_id": attack_id,
                "threat_probability": ta["probability"],
                "assessment": ta["assessment"],
                "recommendation": "See defenses",
            }

        # Format defenses for playbook-service compatibility
        playbook_ready = [
            {
                "technique_id": d["technique_id"],
                "name": d["name"],
                "category": d["category"],
                "description": None,
            }
            for d in defenses
        ]

        now = datetime.utcnow().isoformat() + "Z"
        plan_id = f"playbook--{uuid.uuid4()}"

        plan = {
            "id": plan_id,
            "name": f"Mitigation Plan for {info['name']} ({attack_id})",
            "created": now,
            "modified": now,
            "playbook_types": ["mitigation", "prevention"],
            "created_by": "identity--mitigation-plan-service",
            "severity": severity,
            "threat_assessment": threat_assessment,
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
