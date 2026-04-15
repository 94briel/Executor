import logging
import hashlib
import threading
from pathlib import Path
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Any

from rdflib import Graph, Namespace

logger = logging.getLogger(__name__)

D3F = Namespace("http://d3fend.mitre.org/ontologies/d3fend.owl#")

CATEGORY_KEYWORDS = {
    "harden": [
        "harden", "hardening", "credential", "application",
        "platform", "message", "authentication",
    ],
    "isolate": [
        "isolate", "isolation", "execution", "network",
        "sandbox", "contain",
    ],
    "evict": [
        "evict", "eviction", "process", "credential",
        "terminate", "revok", "lock",
    ],
    "restore": ["restore", "recovery", "backup", "failover"],
}


def _map_to_category(technique_name: str, parent_label: str) -> str:
    combined = f"{technique_name} {parent_label}".lower()
    if any(kw in combined for kw in CATEGORY_KEYWORDS["evict"]):
        return "evict"
    if any(kw in combined for kw in CATEGORY_KEYWORDS["isolate"]):
        return "isolate"
    if any(kw in combined for kw in CATEGORY_KEYWORDS["restore"]):
        return "restore"
    return "harden"


class D3FENDOntologyManager:

    def __init__(self):
        self.graph: Optional[Graph] = None
        self.last_loaded: Optional[datetime] = None
        self.ontology_hash: Optional[str] = None
        self.defense_techniques: Dict[str, Dict[str, Any]] = {}
        self.attack_techniques: Dict[str, Dict[str, Any]] = {}
        self.defense_to_attack_mappings: List[tuple] = []
        self._lock = threading.Lock()
        self._owl_path: Optional[str] = None

    # ── Loading ─────────────────────────────────────────────────────────

    def load(self, owl_path: str) -> None:
        with self._lock:
            path = Path(owl_path)
            if not path.exists():
                raise FileNotFoundError(f"D3FEND ontology not found: {owl_path}")

            self._owl_path = owl_path
            logger.info(f"Loading D3FEND ontology from {owl_path}...")

            content = path.read_text(encoding="utf-8")
            self.graph = Graph()
            self.graph.parse(data=content, format="xml")
            self.graph.bind("d3f", D3F)
            self.ontology_hash = hashlib.md5(content.encode()).hexdigest()[:12]
            self.last_loaded = datetime.now()

            logger.info(f"Ontology parsed: {len(self.graph)} triples")
            self._extract_all_data()

    def reload(self) -> None:
        if self._owl_path is None:
            raise RuntimeError("Ontology was never loaded; call load() first.")
        self.load(self._owl_path)

    # ── Extraction ──────────────────────────────────────────────────────

    def _extract_all_data(self) -> None:
        self._extract_defenses()
        self._extract_attacks()
        self._extract_mappings()
        logger.info(
            f"Extraction complete: {len(self.defense_techniques)} defenses, "
            f"{len(self.attack_techniques)} attacks, "
            f"{len(self.defense_to_attack_mappings)} mappings"
        )

    def _extract_defenses(self) -> None:
        query = """
        PREFIX d3f: <http://d3fend.mitre.org/ontologies/d3fend.owl#>
        PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
        PREFIX owl: <http://www.w3.org/2002/07/owl#>
        SELECT DISTINCT ?tech ?id ?label ?parent ?parentLabel WHERE {
            ?tech d3f:d3fend-id ?id .
            OPTIONAL { ?tech rdfs:label ?label }
            OPTIONAL {
                ?tech rdfs:subClassOf ?parent .
                ?parent a owl:Class .
                OPTIONAL { ?parent rdfs:label ?parentLabel }
            }
        }
        """
        count = 0
        for row in self.graph.query(query):
            tech_id = str(row.id).strip() if row.id else None
            if not tech_id or not tech_id.startswith("D3-"):
                continue
            name = str(row.label) if row.label else tech_id
            parent_label = str(row.parentLabel) if row.parentLabel else ""
            self.defense_techniques[tech_id] = {
                "id": tech_id,
                "name": name,
                "category": _map_to_category(name, parent_label),
                "parent": parent_label,
            }
            count += 1
        logger.info(f"Extracted {count} defense techniques")

    def _extract_attacks(self) -> None:
        query = """
        PREFIX d3f: <http://d3fend.mitre.org/ontologies/d3fend.owl#>
        PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
        SELECT DISTINCT ?tech ?id ?label WHERE {
            ?tech d3f:attack-id ?id .
            OPTIONAL { ?tech rdfs:label ?label }
        }
        """
        count = 0
        for row in self.graph.query(query):
            tech_id = str(row.id).strip() if row.id else None
            if not tech_id:
                continue
            self.attack_techniques[tech_id] = {
                "id": tech_id,
                "name": str(row.label) if row.label else tech_id,
            }
            count += 1
        logger.info(f"Extracted {count} attack techniques")

    def _extract_mappings(self) -> None:
        logger.info("Extracting defense-attack mappings...")
        mappings = set()

        strategies = [
            ("counters", "?def d3f:counters ?atk"),
            ("mitigates", "?def d3f:mitigates ?atk"),
            ("may-counter", "?def d3f:may-counter ?atk"),
            ("blocks", "?def d3f:blocks ?atk"),
            ("may-block", "?def d3f:may-block ?atk"),
            ("detects", "?def d3f:detects ?atk"),
            ("may-detect", "?def d3f:may-detect ?atk"),
            ("kb-reference", "?def d3f:kb-reference ?ref . ?atk d3f:kb-reference ?ref"),
            ("kb-article", "?def d3f:kb-article ?article . ?atk d3f:kb-article ?article"),
            (
                "via-artifact",
                "?def d3f:produces|d3f:modifies|d3f:analyzes|d3f:strengthens|d3f:hardens|d3f:uses|d3f:filters|d3f:monitors|d3f:isolates|d3f:disables|d3f:deletes|d3f:restricts|d3f:spoofs|d3f:regenerates|d3f:restores|d3f:maps ?art . "
                "?atk d3f:accesses|d3f:modifies|d3f:produces|d3f:uses ?art",
            ),
        ]

        for name, pattern in strategies:
            query = f"""
            PREFIX d3f: <http://d3fend.mitre.org/ontologies/d3fend.owl#>
            SELECT DISTINCT ?defId ?atkId WHERE {{
                ?def d3f:d3fend-id ?defId .
                ?atk d3f:attack-id ?atkId .
                {pattern} .
            }}
            """
            count = 0
            try:
                for row in self.graph.query(query):
                    if row.defId and row.atkId:
                        mappings.add((str(row.defId).strip(), str(row.atkId).strip()))
                        count += 1
                if count > 0:
                    logger.info(f"Strategy '{name}': {count} mappings")
            except Exception as e:
                logger.warning(f"Strategy '{name}' failed: {e}")

        # Catch-all: any d3fend predicate between a defense and an attack
        query_all = """
        PREFIX d3f: <http://d3fend.mitre.org/ontologies/d3fend.owl#>
        SELECT DISTINCT ?defId ?atkId WHERE {
            ?def d3f:d3fend-id ?defId .
            ?atk d3f:attack-id ?atkId .
            ?def ?p ?atk .
            FILTER(STRSTARTS(STR(?p), "http://d3fend.mitre.org"))
        }
        """
        count_all = 0
        for row in self.graph.query(query_all):
            if row.defId and row.atkId:
                mappings.add((str(row.defId).strip(), str(row.atkId).strip()))
                count_all += 1
        if count_all > 0:
            logger.info(f"Strategy 'all-predicates': {count_all} relationships")

        self.defense_to_attack_mappings = list(mappings)
        logger.info(f"Total unique mappings: {len(self.defense_to_attack_mappings)}")

    # ── Accessors ───────────────────────────────────────────────────────

    def get_all_defenses(self) -> Dict[str, Dict[str, Any]]:
        return self.defense_techniques.copy()

    def get_all_attacks(self) -> Dict[str, Dict[str, Any]]:
        return self.attack_techniques.copy()

    def get_all_mappings(self) -> List[tuple]:
        return self.defense_to_attack_mappings.copy()

    def get_statistics(self) -> Dict[str, Any]:
        return {
            "total_triples": len(self.graph) if self.graph else 0,
            "ontology_hash": self.ontology_hash,
            "last_loaded": self.last_loaded.isoformat() if self.last_loaded else None,
            "defense_count": len(self.defense_techniques),
            "attack_count": len(self.attack_techniques),
            "mapping_count": len(self.defense_to_attack_mappings),
        }
