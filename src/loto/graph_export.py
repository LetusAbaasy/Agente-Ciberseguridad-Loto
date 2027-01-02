"""Simulación what-if de caminos de ataque y exportación JSON/GraphML para herramientas externas."""
from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from typing import Any


def _edge_endpoints(edge: dict[str, Any]) -> tuple[str, str]:
    src = str(edge.get("source") or edge.get("from") or "")
    dst = str(edge.get("target") or edge.get("to") or "")
    return src, dst


def _count_reachable_pairs(nodes: list[dict[str, Any]], edges: list[dict[str, Any]]) -> tuple[int, list[tuple[str, str]]]:
    node_ids = {str(n.get("id") or "") for n in nodes if n.get("id")}
    adj: dict[str, list[str]] = {nid: [] for nid in node_ids}
    for edge in edges:
        src, dst = _edge_endpoints(edge)
        if src in adj and dst in node_ids:
            adj[src].append(dst)
    pairs: list[tuple[str, str]] = []
    for start in sorted(node_ids):
        visited: set[str] = {start}
        stack = [start]
        while stack:
            curr = stack.pop()
            for nxt in adj.get(curr, []):
                if nxt not in visited:
                    visited.add(nxt)
                    stack.append(nxt)
        for end in visited:
            if end != start:
                pairs.append((start, end))
    return len(pairs), pairs


def simulate_node_removal(
    graph: dict[str, Any],
    disabled_node_ids: list[str],
) -> dict[str, Any]:
    """Calcula cuántos caminos de ataque / pares alcanzables se rompen al desactivar nodos."""
    nodes = [n for n in (graph.get("nodes") or []) if isinstance(n, dict)]
    edges = [e for e in (graph.get("edges") or []) if isinstance(e, dict)]
    disabled = {nid.strip() for nid in disabled_node_ids if nid and nid.strip()}

    baseline_count, _ = _count_reachable_pairs(nodes, edges)
    remaining_nodes = [n for n in nodes if str(n.get("id") or "") not in disabled]
    remaining_edges = [
        e for e in edges if _edge_endpoints(e)[0] not in disabled and _edge_endpoints(e)[1] not in disabled
    ]
    after_count, _ = _count_reachable_pairs(remaining_nodes, remaining_edges)
    broken = max(0, baseline_count - after_count)
    reduction_pct = round((broken / baseline_count) * 100.0, 2) if baseline_count > 0 else 0.0
    return {
        "disabled_nodes": sorted(disabled),
        "baseline_edges": len(edges),
        "remaining_edges": len(remaining_edges),
        "broken_edges": len(edges) - len(remaining_edges),
        "baseline_reachable_paths": baseline_count,
        "remaining_reachable_paths": after_count,
        "broken_paths": broken,
        "reduction_percent": reduction_pct,
    }


def export_graph_json(graph: dict[str, Any], *, fmt: str = "cytoscape") -> str:
    """Exporta el grafo en JSON estándar o formato compatible con Cytoscape/BloodHound."""
    nodes = [n for n in (graph.get("nodes") or []) if isinstance(n, dict)]
    edges = [e for e in (graph.get("edges") or []) if isinstance(e, dict)]
    kind = fmt.strip().lower()
    if kind == "cytoscape":
        elements: list[dict[str, Any]] = []
        for n in nodes:
            elements.append({"data": {**n, "id": str(n.get("id") or "")}})
        for idx, e in enumerate(edges):
            src, dst = _edge_endpoints(e)
            elements.append(
                {
                    "data": {
                        **e,
                        "id": str(e.get("id") or f"e{idx}"),
                        "source": src,
                        "target": dst,
                    }
                }
            )
        return json.dumps({"elements": elements, "metrics": graph.get("metrics", {})}, ensure_ascii=False, indent=2)
    return json.dumps(graph, ensure_ascii=False, indent=2)


def export_graph_graphml(graph: dict[str, Any]) -> str:
    """Exporta el grafo en formato XML GraphML para Cytoscape, Gephi o análisis externo."""
    ns = "http://graphml.graphdrawing.org/xmlns"
    ET.register_namespace("", ns)
    root = ET.Element(f"{{{ns}}}graphml")
    key_label = ET.SubElement(root, f"{{{ns}}}key", {"id": "d_label", "for": "node", "attr.name": "label", "attr.type": "string"})
    _ = key_label
    ET.SubElement(root, f"{{{ns}}}key", {"id": "d_type", "for": "node", "attr.name": "type", "attr.type": "string"})
    ET.SubElement(root, f"{{{ns}}}key", {"id": "d_rel", "for": "edge", "attr.name": "relationship", "attr.type": "string"})
    graph_el = ET.SubElement(root, f"{{{ns}}}graph", {"id": "loto-attack-graph", "edgedefault": "directed"})

    for node in graph.get("nodes") or []:
        if not isinstance(node, dict):
            continue
        nid = str(node.get("id") or "")
        if not nid:
            continue
        n_el = ET.SubElement(graph_el, f"{{{ns}}}node", {"id": nid})
        d1 = ET.SubElement(n_el, f"{{{ns}}}data", {"key": "d_label"})
        d1.text = str(node.get("label") or nid)
        d2 = ET.SubElement(n_el, f"{{{ns}}}data", {"key": "d_type"})
        d2.text = str(node.get("type") or node.get("kind") or "entity")

    for idx, edge in enumerate(graph.get("edges") or []):
        if not isinstance(edge, dict):
            continue
        src, dst = _edge_endpoints(edge)
        if not src or not dst:
            continue
        e_el = ET.SubElement(graph_el, f"{{{ns}}}edge", {"id": f"e{idx}", "source": src, "target": dst})
        d_rel = ET.SubElement(e_el, f"{{{ns}}}data", {"key": "d_rel"})
        d_rel.text = str(edge.get("relationship") or edge.get("label") or "linked_to")

    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode")


def export_plantuml(graph: dict[str, Any], *, diagram: str = "component") -> str:
    """Genera un diagrama UML textual formal: componente o secuencia."""
    kind = diagram.strip().lower()
    lines = ["@startuml", "left to right direction", "skinparam shadowing false"]
    nodes = [node for node in (graph.get("nodes") or []) if isinstance(node, dict)]
    edges = [edge for edge in (graph.get("edges") or []) if isinstance(edge, dict)]
    if kind == "sequence":
        lines.append("title Loto assessment sequence")
        for node in nodes[:40]:
            nid = str(node.get("id") or "").strip()
            label = str(node.get("label") or nid).replace('"', "")
            if nid:
                lines.append(f'participant "{label}" as {nid}')
        for edge in edges[:100]:
            src, dst = _edge_endpoints(edge)
            if not src or not dst:
                continue
            rel = str(edge.get("relationship") or edge.get("label") or "linked")
            lines.append(f"{src} -> {dst}: {rel}")
    else:
        lines.append("title Loto attack path components")
        for node in nodes[:100]:
            nid = str(node.get("id") or "").strip()
            if not nid:
                continue
            label = str(node.get("label") or nid).replace('"', "")
            node_type = str(node.get("type") or node.get("kind") or "component").lower()
            if node_type in {"finding", "vulnerability", "finding_id"}:
                lines.append(f'node "{label}" as {nid}')
            elif node_type in {"actor", "adversary", "user"}:
                lines.append(f'actor "{label}" as {nid}')
            elif node_type in {"asset", "host", "device"}:
                lines.append(f'database "{label}" as {nid}')
            else:
                lines.append(f'component "{label}" as {nid}')
        for edge in edges[:200]:
            src, dst = _edge_endpoints(edge)
            if not src or not dst:
                continue
            rel = str(edge.get("relationship") or edge.get("label") or "linked")
            lines.append(f"{src} --> {dst} : {rel}")
    lines.append("@enduml")
    return "\n".join(lines) + "\n"
