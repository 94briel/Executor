"""
D3FEND JSON-LD resolver.

Parses the D3FEND OWL ontology once at service startup and exposes a
:meth:`resolve` method that takes a JSON-LD document carrying NamedIndividuals
of D3FEND mitigation classes and returns the flat ``[{technique_id, name,
category, description}, ...]`` list that :class:`CACAOFormatter` already
consumes.

The OWL is the authoritative source of ``d3fend-id`` and category bindings; the
JSON-LD payload only needs to declare each instance's ``@type`` (a D3FEND
class URI). Optional ``@id`` and ``rdfs:label`` are passed through.
"""
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import rdflib
from rdflib.namespace import RDFS

logger = logging.getLogger(__name__)

D3FEND_NS = rdflib.Namespace("http://d3fend.mitre.org/ontologies/d3fend.owl#")
_D3FEND_ID_PRED = D3FEND_NS["d3fend-id"]
_ENABLES_PRED = D3FEND_NS["enables"]
_TACTIC_URIS: Set[rdflib.URIRef] = {
    D3FEND_NS.Harden, D3FEND_NS.Isolate, D3FEND_NS.Evict, D3FEND_NS.Restore,
    D3FEND_NS.Detect, D3FEND_NS.Model, D3FEND_NS.Deceive,
}

# Default JSON-LD prefixes accepted in compact payloads when @context is absent.
_DEFAULT_CONTEXT = {
    "d3f": str(D3FEND_NS),
    "d3fend": str(D3FEND_NS),
    "rdfs": str(RDFS),
}


class D3FENDResolver:
    """Resolve JSON-LD D3FEND mitigation-action instances against the OWL ontology."""

    def __init__(self, owl_path: str) -> None:
        path = Path(owl_path)
        if not path.exists():
            raise FileNotFoundError(f"D3FEND OWL not found at {path}")

        graph = rdflib.Graph()
        graph.parse(path.as_posix(), format="xml")
        self._graph = graph

        self._class_to_id: Dict[rdflib.URIRef, str] = {}
        self._class_to_label: Dict[rdflib.URIRef, str] = {}
        self._class_to_category: Dict[rdflib.URIRef, Optional[str]] = {}

        for cls, _, did in graph.triples((None, _D3FEND_ID_PRED, None)):
            if not isinstance(cls, rdflib.URIRef):
                continue
            did_str = str(did)
            if not did_str.startswith("D3-"):
                continue
            self._class_to_id[cls] = did_str
            label = next(graph.objects(cls, RDFS.label), None)
            self._class_to_label[cls] = str(label) if label else cls.split("#")[-1]

        logger.info(
            "D3FENDResolver loaded %d mitigation classes from %s",
            len(self._class_to_id), path,
        )

    def _resolve_category(self, cls: rdflib.URIRef) -> Optional[str]:
        if cls in self._class_to_category:
            return self._class_to_category[cls]

        seen: Set[rdflib.URIRef] = set()
        frontier: List[rdflib.URIRef] = [cls]
        category: Optional[str] = None
        while frontier and category is None:
            next_frontier: List[rdflib.URIRef] = []
            for node in frontier:
                if node in seen:
                    continue
                seen.add(node)
                for tactic in self._graph.objects(node, _ENABLES_PRED):
                    if tactic in _TACTIC_URIS:
                        category = str(tactic).rsplit("#", 1)[-1]
                        break
                if category:
                    break
                for parent in self._graph.objects(node, RDFS.subClassOf):
                    if isinstance(parent, rdflib.URIRef):
                        next_frontier.append(parent)
            frontier = next_frontier

        self._class_to_category[cls] = category
        return category

    def _expand_type(self, type_token: str, context: Dict[str, str]) -> rdflib.URIRef:
        if type_token.startswith("http://") or type_token.startswith("https://"):
            return rdflib.URIRef(type_token)
        if ":" in type_token:
            prefix, local = type_token.split(":", 1)
            base = context.get(prefix) or _DEFAULT_CONTEXT.get(prefix)
            if base:
                return rdflib.URIRef(base + local)
        vocab = context.get("@vocab")
        if vocab:
            return rdflib.URIRef(vocab + type_token)
        # Bare local name — assume D3FEND namespace.
        return D3FEND_NS[type_token]

    @staticmethod
    def _normalise_context(raw: Any) -> Dict[str, str]:
        if not raw:
            return {}
        if isinstance(raw, str):
            return {}  # remote contexts are not fetched; rely on defaults
        if isinstance(raw, list):
            merged: Dict[str, str] = {}
            for item in raw:
                merged.update(D3FENDResolver._normalise_context(item))
            return merged
        if isinstance(raw, dict):
            return {k: v for k, v in raw.items() if isinstance(v, str)}
        return {}

    @staticmethod
    def _coerce_instances(payload: Any) -> List[Dict[str, Any]]:
        """Accept either a JSON-LD doc with @graph or a bare list of instances."""
        if payload is None:
            return []
        if isinstance(payload, list):
            return [item for item in payload if isinstance(item, dict)]
        if isinstance(payload, dict):
            graph = payload.get("@graph")
            if isinstance(graph, list):
                return [item for item in graph if isinstance(item, dict)]
            if "@type" in payload:
                return [payload]
        raise ValueError("defenses must be a JSON-LD object with @graph or a list of instances")

    def resolve(self, payload: Any) -> List[Dict[str, Any]]:
        """Resolve a JSON-LD payload to the flat dict list the formatter eats."""
        context: Dict[str, str] = {}
        if isinstance(payload, dict):
            context = self._normalise_context(payload.get("@context"))

        instances = self._coerce_instances(payload)
        if not instances:
            raise ValueError("defenses payload contains no D3FEND action instances")

        resolved: List[Dict[str, Any]] = []
        for idx, inst in enumerate(instances):
            type_field = inst.get("@type")
            if isinstance(type_field, list):
                type_field = next((t for t in type_field if isinstance(t, str)), None)
            if not isinstance(type_field, str):
                raise ValueError(f"defense #{idx} is missing an '@type'")

            class_uri = self._expand_type(type_field, context)
            d3fend_id = self._class_to_id.get(class_uri)
            if not d3fend_id:
                raise ValueError(
                    f"@type '{type_field}' (resolved {class_uri}) is not a known "
                    f"D3FEND mitigation class with a d3fend-id"
                )

            label = inst.get("rdfs:label") or inst.get(str(RDFS.label))
            if isinstance(label, dict):
                label = label.get("@value")
            name = str(label) if label else self._class_to_label.get(class_uri, d3fend_id)

            description = inst.get("description") or inst.get("rdfs:comment")
            if isinstance(description, dict):
                description = description.get("@value")

            category = self._resolve_category(class_uri) or "Harden"

            resolved.append({
                "technique_id": d3fend_id,
                "name": name,
                "category": category,
                "description": str(description) if description else None,
                "instance_id": inst.get("@id"),
                "class_uri": str(class_uri),
            })

        return resolved
