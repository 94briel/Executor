import logging
from typing import List, Dict, Any, Tuple
from dataclasses import dataclass, field

from problog.program import PrologString
from problog import get_evaluatable

logger = logging.getLogger(__name__)


# ── Evidence helpers ────────────────────────────────────────────────────────

@dataclass
class AlertEvidence:
    """
    Evidence variables for brute-force threat assessment.

    Each field maps to a ProbLog fact whose probability is derived from the
    raw value via piecewise-linear interpolation (see ``_interpolate``).

    Fields
    ------
    alert_id : str
        Unique identifier for the alert being assessed.
    attack_id : str
        MITRE ATT&CK technique ID (e.g. "T1110").
    attempt_rate : float
        Login attempts per minute from the attacker IP, computed by dividing
        ``consecutive_failures`` by the elapsed time since the earliest failure
        in the rolling window.  Most diagnostic signal for brute force.
    is_off_hours : bool
        True when the alert timestamp falls outside business hours (weekends
        or outside the BUSINESS_HOURS_START..END window).
    source_is_external : bool
        True when the source IP is not in any RFC 1918 / RFC 6598 range.
    consecutive_failures : int
        Raw count of single-login-fail alerts (rule 110020) for this source IP
        within the rolling window, queried live from the Wazuh Indexer.
    asset_criticality : str
        Criticality tier of the targeted asset: "low", "medium", "high",
        or "critical".  Kept from the original model.
    """

    alert_id: str
    attack_id: str
    attempt_rate: float = 0.0
    is_off_hours: bool = False
    source_is_external: bool = True
    consecutive_failures: int = 0
    asset_criticality: str = "medium"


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
        """
        Build a ProbLog program from the brute-force evidence variables and
        run exact inference to compute P(real_threat).

        Probabilistic facts
        --------------------
        Each evidence dimension is mapped to one or more ProbLog facts whose
        probability is derived from the raw value via piecewise-linear
        interpolation (``_interpolate``).  This avoids hard buckets and lets
        every continuous value produce a distinct probability.

        Logical rules
        -------------
        The rules encode domain knowledge about when a brute-force attempt
        should be considered a real threat:

            real_threat :- high_rate, external_source.
            real_threat :- medium_rate, off_hours, external_source.
            real_threat :- medium_rate, asset_critical.
            real_threat :- high_failures, external_source.
            real_threat :- high_rate, off_hours.
            real_threat :- high_failures, high_rate.
        """
        program = self._build_brute_force_program(evidence)
        results = _evaluate_problog(program)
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
                "attempt_rate": evidence.attempt_rate,
                "consecutive_failures": evidence.consecutive_failures,
                "source_is_external": evidence.source_is_external,
                "is_off_hours": evidence.is_off_hours,
                "asset_criticality": evidence.asset_criticality,
                "problog_results": {k: round(v, 4) for k, v in results.items()},
            },
        )

    # ── ProbLog program builder ────────────────────────────────────────

    @staticmethod
    def _interpolate(
        value: float,
        knots: List[Tuple[float, float]],
    ) -> float:
        """
        Piecewise-linear interpolation.

        *knots* is a sorted list of ``(input_value, probability)`` pairs.
        Values below the first knot clamp to its probability; values above
        the last knot clamp to its probability.

        Example::

            _interpolate(12, [(0, 0.05), (10, 0.40), (30, 0.90)])
            # → 0.40 + (12-10)/(30-10) * (0.90-0.40) = 0.45
        """
        if value <= knots[0][0]:
            return knots[0][1]
        if value >= knots[-1][0]:
            return knots[-1][1]
        for i in range(len(knots) - 1):
            x0, y0 = knots[i]
            x1, y1 = knots[i + 1]
            if x0 <= value <= x1:
                t = (value - x0) / (x1 - x0)
                return y0 + t * (y1 - y0)
        return knots[-1][1]

    def _build_brute_force_program(self, evidence: AlertEvidence) -> str:
        """
        Generate the ProbLog program string for brute-force assessment.

        Maps each evidence variable to probabilistic facts via calibrated
        interpolation knots, then emits the threat-combination rules.
        """
        lines = [
            f"% Brute-force threat assessment for {evidence.alert_id}",
            f"% attempt_rate={evidence.attempt_rate} "
            f"failures={evidence.consecutive_failures} "
            f"external={evidence.source_is_external} "
            f"off_hours={evidence.is_off_hours} "
            f"asset={evidence.asset_criticality}",
            "",
        ]

        # ── attempt_rate → high_rate / medium_rate ────────────────────
        #
        # Knots chosen empirically:
        #   - < 5 req/min:  normal user retrying a password
        #   - 5-15 req/min: suspicious, could be scripted
        #   - 15-30 req/min: likely automated attack
        #   - > 30 req/min: almost certainly automated
        p_high_rate = self._interpolate(
            evidence.attempt_rate,
            [(0, 0.02), (5, 0.08), (15, 0.45), (30, 0.88), (60, 0.97)],
        )
        p_medium_rate = self._interpolate(
            evidence.attempt_rate,
            [(0, 0.05), (3, 0.25), (8, 0.70), (15, 0.88), (30, 0.80), (60, 0.65)],
        )
        lines.append(f"{p_high_rate:.4f}::high_rate.")
        lines.append(f"{p_medium_rate:.4f}::medium_rate.")

        # ── consecutive_failures → high_failures ──────────────────────
        #
        # Raw count of rule-110020 fires in the window.
        # 5 failures already triggered rule 110021, so even small counts
        # are meaningful.  20+ is very aggressive.
        p_high_failures = self._interpolate(
            evidence.consecutive_failures,
            [(0, 0.03), (5, 0.20), (10, 0.55), (20, 0.88), (50, 0.97)],
        )
        lines.append(f"{p_high_failures:.4f}::high_failures.")

        # ── source_is_external → external_source ─────────────────────
        #
        # External IPs have a much higher prior of being malicious.
        # Internal IPs still get a small probability — an insider or
        # compromised host is possible.
        if evidence.source_is_external:
            lines.append("0.95::external_source.")
        else:
            lines.append("0.15::external_source.")

        # ── is_off_hours → off_hours ─────────────────────────────────
        #
        # Attacks outside business hours are more suspicious because
        # legitimate users rarely attempt logins at 3 AM.
        if evidence.is_off_hours:
            lines.append("0.92::off_hours.")
        else:
            lines.append("0.10::off_hours.")

        # ── asset_criticality → asset_critical ───────────────────────
        #
        # Higher-criticality assets lower the threshold for action.
        p_asset = {
            "critical": 0.93,
            "high": 0.75,
            "medium": 0.30,
            "low": 0.10,
        }.get(evidence.asset_criticality, 0.30)
        lines.append(f"{p_asset:.2f}::asset_critical.")

        # ── Threat combination rules ─────────────────────────────────
        #
        # Each rule encodes a plausible attack scenario:
        #
        #   1. Fast rate from the internet          → almost certainly real
        #   2. Medium rate + off-hours + external   → suspicious timing
        #   3. Medium rate + critical asset          → can't afford to wait
        #   4. Many failures from the internet      → volume alone is telling
        #   5. Fast rate at odd hours               → automated + timed
        #   6. Many failures + fast rate            → sustained hammering
        lines.extend([
            "",
            "% Threat combination rules",
            "real_threat :- high_rate, external_source.",
            "real_threat :- medium_rate, off_hours, external_source.",
            "real_threat :- medium_rate, asset_critical.",
            "real_threat :- high_failures, external_source.",
            "real_threat :- high_rate, off_hours.",
            "real_threat :- high_failures, high_rate.",
            "",
            "% Queries",
            "query(real_threat).",
            "query(high_rate).",
            "query(medium_rate).",
            "query(high_failures).",
            "query(external_source).",
            "query(off_hours).",
            "query(asset_critical).",
        ])

        program = "\n".join(lines)
        logger.debug("ProbLog program:\n%s", program)
        return program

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
