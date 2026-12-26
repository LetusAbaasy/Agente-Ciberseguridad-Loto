"""Attack Path Graph interactivo, conservador y offline (SVG sin CDN)."""
from __future__ import annotations

import collections
import html
import json
import pathlib
import re
from typing import Any

NODE_TYPES = ("asset", "finding", "cwe", "capec", "attack")
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info", "not_determined")


def _safe_id(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", value.strip())
    if not cleaned:
        return "node_unknown"
    if cleaned[0].isdigit():
        cleaned = "n_" + cleaned
    return cleaned


def _compute_metrics_and_choke_points(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Calcula grado, intermediación (Brandes) y puntos de articulación (Tarjan)."""
    node_map = {n["id"]: n for n in nodes}
    adj: dict[str, set[str]] = {n["id"]: set() for n in nodes}
    in_deg: dict[str, int] = {n["id"]: 0 for n in nodes}
    out_deg: dict[str, int] = {n["id"]: 0 for n in nodes}

    for edge in edges:
        src = edge["from"]
        dst = edge["to"]
        if src not in node_map or dst not in node_map or src == dst:
            continue
        out_deg[src] += 1
        in_deg[dst] += 1
        adj[src].add(dst)
        adj[dst].add(src)

    # Tarjan's articulation points on undirected graph
    disc: dict[str, int] = {}
    low: dict[str, int] = {}
    parent: dict[str, str | None] = {}
    art_points: set[str] = set()
    timer = [0]

    for start in node_map:
        if start in disc:
            continue
        stack: list[tuple[str, list[str], int]] = [(start, sorted(adj[start]), 0)]
        disc[start] = low[start] = timer[0]
        timer[0] += 1
        parent[start] = None
        root_children = 0
        while stack:
            u, neighbors, idx = stack[-1]
            if idx < len(neighbors):
                stack[-1] = (u, neighbors, idx + 1)
                v = neighbors[idx]
                if v not in disc:
                    parent[v] = u
                    if u == start:
                        root_children += 1
                    disc[v] = low[v] = timer[0]
                    timer[0] += 1
                    stack.append((v, sorted(adj[v]), 0))
                elif v != parent[u]:
                    if disc[v] < low[u]:
                        low[u] = disc[v]
            else:
                stack.pop()
                p = parent[u]
                if p is not None:
                    if low[u] < low[p]:
                        low[p] = low[u]
                    if p != start and low[u] >= disc[p]:
                        art_points.add(p)
        if root_children > 1:
            art_points.add(start)

    # Brandes betweenness centrality (undirected, unweighted)
    cb: dict[str, float] = {nid: 0.0 for nid in node_map}
    node_ids = list(node_map)
    n_count = len(node_ids)
    # Cap exact computation if graph is huge to keep CLI snappy
    sample_sources = node_ids if n_count <= 250 else node_ids[:250]
    for s in sample_sources:
        order: list[str] = []
        pred: dict[str, list[str]] = {nid: [] for nid in node_ids}
        sigma: dict[str, float] = {nid: 0.0 for nid in node_ids}
        sigma[s] = 1.0
        dist: dict[str, int] = {nid: -1 for nid in node_ids}
        dist[s] = 0
        queue: collections.deque[str] = collections.deque([s])
        while queue:
            v = queue.popleft()
            order.append(v)
            for w in adj[v]:
                if dist[w] < 0:
                    queue.append(w)
                    dist[w] = dist[v] + 1
                if dist[w] == dist[v] + 1:
                    sigma[w] += sigma[v]
                    pred[w].append(v)
        delta: dict[str, float] = {nid: 0.0 for nid in node_ids}
        while order:
            w = order.pop()
            for v in pred[w]:
                if sigma[w] > 0:
                    delta[v] += (sigma[v] / sigma[w]) * (1.0 + delta[w])
            if w != s:
                cb[w] += delta[w]

    norm = float((n_count - 1) * (n_count - 2)) if n_count > 2 else 1.0
    if len(sample_sources) < n_count and sample_sources:
        scale = n_count / float(len(sample_sources))
    else:
        scale = 1.0

    max_deg = max((len(adj[nid]) for nid in node_ids), default=1) or 1
    choke_points: list[dict[str, Any]] = []

    for nid, node in node_map.items():
        undir_deg = len(adj[nid])
        betw = round((cb[nid] * scale) / norm, 4) if n_count > 2 else 0.0
        is_art = nid in art_points and undir_deg >= 2
        score = round(min(1.0, betw * 0.6 + (undir_deg / max_deg) * 0.25 + (0.25 if is_art else 0.0)), 4)
        is_choke = bool(is_art or betw >= 0.15 or (undir_deg >= 3 and score >= 0.45))
        node["in_degree"] = in_deg[nid]
        node["out_degree"] = out_deg[nid]
        node["degree"] = undir_deg
        node["betweenness"] = betw
        node["is_articulation_point"] = is_art
        node["choke_score"] = score
        node["is_choke_point"] = is_choke
        if is_choke:
            reason_parts = []
            if is_art:
                reason_parts.append("punto de articulación")
            if betw >= 0.15:
                reason_parts.append(f"alta intermediación ({betw:.2f})")
            if undir_deg >= 3:
                reason_parts.append(f"alta conectividad (grado {undir_deg})")
            choke_points.append({
                "id": nid,
                "type": node["type"],
                "label": node["label"],
                "degree": undir_deg,
                "in_degree": in_deg[nid],
                "out_degree": out_deg[nid],
                "betweenness": betw,
                "is_articulation_point": is_art,
                "choke_score": score,
                "reason": ", ".join(reason_parts) or "nodo conector",
            })

    choke_points.sort(key=lambda item: (-item["choke_score"], -item["betweenness"], -item["degree"], item["id"]))
    return choke_points


def _extract_cwe_ids(finding: dict[str, Any]) -> list[str]:
    result: list[str] = []
    meta = finding.get("vulnerability_metadata")
    if isinstance(meta, dict):
        cwe_obj = meta.get("cwe")
        if isinstance(cwe_obj, dict):
            for cid in cwe_obj.get("ids") or []:
                val = str(cid).strip().upper()
                if val and val not in result:
                    result.append(val)
    for cid in finding.get("cwe_ids") or []:
        val = str(cid).strip().upper()
        if val and val not in result:
            result.append(val)
    return result


def _extract_capec_patterns(finding: dict[str, Any]) -> list[tuple[str, str]]:
    """Devuelve lista de tuplas (capec_id, label)."""
    result: list[tuple[str, str]] = []
    seen: set[str] = set()
    meta = finding.get("vulnerability_metadata")
    raw_items: list[Any] = []
    if isinstance(meta, dict):
        capec_obj = meta.get("capec")
        if isinstance(capec_obj, dict):
            raw_items.extend(capec_obj.get("patterns") or [])
    raw_items.extend(finding.get("capec_ids") or finding.get("capec") or [])
    for item in raw_items:
        if isinstance(item, dict):
            cid = str(item.get("id") or item.get("capec_id") or item.get("pattern_id") or "").strip().upper()
            label = str(item.get("name") or item.get("title") or cid).strip()
        else:
            cid = str(item).strip().upper()
            label = cid
        if cid and not cid.startswith("CAPEC-") and cid.isdigit():
            cid = f"CAPEC-{cid}"
        if cid and cid not in seen:
            seen.add(cid)
            result.append((cid, label if label != cid else cid))
    return result


def _extract_attack_mappings(finding: dict[str, Any]) -> list[dict[str, str]]:
    result: list[dict[str, str]] = []
    seen: set[str] = set()
    reporting = finding.get("reporting")
    raw_mappings: list[Any] = []
    if isinstance(reporting, dict):
        attack_obj = reporting.get("attack_mapping")
        if isinstance(attack_obj, dict):
            raw_mappings.extend(attack_obj.get("mappings") or [])
    raw_mappings.extend(finding.get("attack_mappings") or finding.get("attack_techniques") or [])
    for item in raw_mappings:
        if isinstance(item, dict):
            sub_id = item.get("subtechnique_id")
            tech_id = item.get("technique_id") or item.get("external_id") or item.get("id")
            tid = str(sub_id or tech_id or "").strip().upper()
            if not tid:
                continue
            name = str(item.get("technique") or item.get("name") or tid).strip()
            tactic = str(item.get("tactic") or item.get("tactic_id") or "").strip()
            conf = str(item.get("confidence") or "medium").strip().lower()
        else:
            tid = str(item).strip().upper()
            if not tid:
                continue
            name = tid
            tactic = ""
            conf = "low"
        if tid not in seen:
            seen.add(tid)
            result.append({"id": tid, "name": name, "tactic": tactic, "confidence": conf})
    return result


def build_graph(doc: dict[str, Any]) -> dict[str, Any]:
    """Construye el grafo offline con activos, hallazgos, CWE, CAPEC, ATT&CK y choke points."""
    nodes_by_id: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def add_node(node: dict[str, Any]) -> None:
        nid = node["id"]
        if nid not in nodes_by_id:
            nodes_by_id[nid] = node
        else:
            # Merge missing optional attributes conservatively
            existing = nodes_by_id[nid]
            for key, value in node.items():
                if key not in existing or existing[key] in (None, "", []):
                    existing[key] = value

    def add_edge(src: str, dst: str, relationship: str, evidence: list[Any], confidence: str) -> None:
        key = (src, dst, relationship)
        if key in seen_edges:
            return
        seen_edges.add(key)
        edges.append({
            "from": src,
            "to": dst,
            "relationship": relationship,
            "evidence": list(evidence or []),
            "confidence": confidence or "low",
        })

    assets = doc.get("asset_context", [])
    if not isinstance(assets, list):
        assets = []
    for asset in assets:
        if isinstance(asset, str):
            asset_id = asset
            label = asset
            add_node({"id": asset_id, "type": "asset", "label": label, "confidence": "source"})
        elif isinstance(asset, dict):
            asset_id = str(asset.get("asset_id") or asset.get("hostname") or asset.get("ip") or "asset-unknown")
            label = str(asset.get("hostname") or asset.get("ip") or asset.get("url") or asset.get("component") or asset_id)
            add_node({
                "id": asset_id,
                "type": "asset",
                "label": label,
                "asset_type": asset.get("asset_type"),
                "environment": asset.get("environment"),
                "exposure": asset.get("exposure"),
                "criticality": asset.get("criticality"),
                "confidence": "source",
            })

    for idx, finding in enumerate(doc.get("findings", []), start=1):
        if not isinstance(finding, dict):
            continue
        finding_id = str(finding.get("finding_id") or f"finding-{idx}")
        meta = finding.get("vulnerability_metadata") if isinstance(finding.get("vulnerability_metadata"), dict) else {}
        cvss_obj = meta.get("cvss") if isinstance(meta.get("cvss"), dict) else {}
        epss_obj = meta.get("epss") if isinstance(meta.get("epss"), dict) else {}
        kev_obj = meta.get("kev") if isinstance(meta.get("kev"), dict) else {}
        cve_obj = meta.get("cve") if isinstance(meta.get("cve"), dict) else {}
        cwe_obj = meta.get("cwe") if isinstance(meta.get("cwe"), dict) else {}
        reporting = finding.get("reporting") if isinstance(finding.get("reporting"), dict) else {}
        ssvc_obj = reporting.get("ssvc") if isinstance(reporting.get("ssvc"), dict) else {}
        gov_obj = reporting.get("governance") if isinstance(reporting.get("governance"), dict) else {}
        sla_obj = gov_obj.get("sla") if isinstance(gov_obj.get("sla"), dict) else {}

        kev_status = str(kev_obj.get("status") or "not_checked")
        cvss_score = cvss_obj.get("base_score")
        epss_score = epss_obj.get("score")
        severity = str(finding.get("severity") or cvss_obj.get("severity") or "not_determined").lower()
        confidence = str(finding.get("confidence") or "low").lower()
        source_refs = finding.get("source_refs") or []
        cves = [str(c).upper() for c in (cve_obj.get("ids") or finding.get("cve_ids") or []) if c]

        add_node({
            "id": finding_id,
            "type": "finding",
            "label": str(finding.get("title") or finding_id),
            "severity": severity,
            "confidence": confidence,
            "kev_status": kev_status,
            "cvss_score": cvss_score,
            "epss_score": epss_score,
            "cves": cves,
            "ssvc_decision": ssvc_obj.get("decision"),
            "sla_target_date": sla_obj.get("target_date"),
        })

        refs = finding.get("asset_refs") or finding.get("asset") or []
        if isinstance(refs, (str, dict)):
            refs = [refs]
        for ref in refs:
            ref_id = str(ref.get("asset_id") if isinstance(ref, dict) else ref)
            if not ref_id:
                continue
            add_node({"id": ref_id, "type": "asset", "label": ref_id, "confidence": "inferred-ref"})
            add_edge(ref_id, finding_id, "has-finding", source_refs, confidence)

        cwe_ids = _extract_cwe_ids(finding)
        for cwe_id in cwe_ids:
            add_node({
                "id": cwe_id,
                "type": "cwe",
                "label": cwe_id,
                "confidence": "source",
                "severity": severity,
                "kev_status": kev_status,
            })
            add_edge(finding_id, cwe_id, "exhibits-weakness", cwe_obj.get("source_refs") or source_refs, confidence)

        capec_patterns = _extract_capec_patterns(finding)
        for capec_id, capec_label in capec_patterns:
            add_node({
                "id": capec_id,
                "type": "capec",
                "label": capec_label if capec_label == capec_id else f"{capec_id}: {capec_label}",
                "confidence": "source",
                "severity": severity,
                "kev_status": kev_status,
            })
            if cwe_ids:
                for cwe_id in cwe_ids:
                    add_edge(cwe_id, capec_id, "enables-pattern", source_refs, confidence)
            else:
                add_edge(finding_id, capec_id, "matches-pattern", source_refs, confidence)

        attack_mappings = _extract_attack_mappings(finding)
        for mapping in attack_mappings:
            tid = mapping["id"]
            label = tid if mapping["name"] == tid else f"{tid}: {mapping['name']}"
            add_node({
                "id": tid,
                "type": "attack",
                "label": label,
                "tactic": mapping["tactic"] or None,
                "confidence": mapping["confidence"],
                "severity": severity,
                "kev_status": kev_status,
            })
            if capec_patterns:
                for capec_id, _ in capec_patterns:
                    add_edge(capec_id, tid, "maps-to-attack", source_refs, mapping["confidence"])
            else:
                add_edge(finding_id, tid, "maps-to-attack", source_refs, mapping["confidence"])

    nodes = list(nodes_by_id.values())
    choke_points = _compute_metrics_and_choke_points(nodes, edges)

    by_type = {ntype: 0 for ntype in NODE_TYPES}
    by_severity: dict[str, int] = {}
    kev_listed = 0
    for node in nodes:
        t = node.get("type", "other")
        by_type[t] = by_type.get(t, 0) + 1
        if t == "finding":
            sev = str(node.get("severity") or "not_determined")
            by_severity[sev] = by_severity.get(sev, 0) + 1
            if node.get("kev_status") == "listed":
                kev_listed += 1

    return {
        "schema_version": "1.1",
        "mode": "conservative-offline",
        "nodes": nodes,
        "edges": edges,
        "choke_points": choke_points,
        "summary": {
            "total_nodes": len(nodes),
            "total_edges": len(edges),
            "nodes_by_type": by_type,
            "findings_by_severity": by_severity,
            "kev_listed_findings": kev_listed,
            "choke_point_count": len(choke_points),
        },
        "limitations": [
            "Las relaciones representan asociaciones de evidencia; no demuestran una ruta explotable ni atribución.",
            "Los choke points son métricas topológicas (articulación, intermediación y grado) para priorizar revisión humana.",
        ],
    }


def mermaid(graph: dict[str, Any]) -> str:
    lines = ["flowchart LR"]
    for node in graph.get("nodes", []):
        label = str(node.get("label", node["id"])).replace('"', "'")
        nid = _safe_id(str(node["id"]))
        ntype = node.get("type", "node")
        if ntype == "asset":
            lines.append(f'  {nid}[("{label}")]')
        elif ntype == "attack":
            lines.append(f'  {nid}{{{{"{label}"}}}}')
        elif node.get("is_choke_point"):
            lines.append(f'  {nid}[["{label} (choke)"]]')
        else:
            lines.append(f'  {nid}["{label}"]')
    for edge in graph.get("edges", []):
        src = _safe_id(str(edge["from"]))
        dst = _safe_id(str(edge["to"]))
        rel = str(edge.get("relationship", "rel")).replace("|", "/")
        lines.append(f"  {src} -->|{rel}| {dst}")
    return "\n".join(lines) + "\n"


def html_report(graph: dict[str, Any], path: pathlib.Path) -> None:
    """Genera un grafo interactivo SVG completamente offline (cero CDN)."""
    payload = json.dumps(graph, ensure_ascii=False).replace("</", "<\\/")
    summary = graph.get("summary") or {}
    total_nodes = int(summary.get("total_nodes", len(graph.get("nodes", []))))
    total_edges = int(summary.get("total_edges", len(graph.get("edges", []))))
    choke_count = int(summary.get("choke_point_count", len(graph.get("choke_points", []))))
    kev_count = int(summary.get("kev_listed_findings", 0))
    title = html.escape("Attack Path Graph — Loto Offline")

    page = f"""<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<style>
  :root {{
    --bg: #0f172a;
    --panel: #111827;
    --card: #1e293b;
    --border: #334155;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --choke: #f97316;
    --kev: #ef4444;
    --sev-critical: #dc2626;
    --sev-high: #ea580c;
    --sev-medium: #eab308;
    --sev-low: #22c55e;
    --sev-info: #38bdf8;
    --sev-nd: #64748b;
    --type-asset: #0ea5e9;
    --type-cwe: #a855f7;
    --type-capec: #ec4899;
    --type-attack: #f43f5e;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    font: 14px/1.45 system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    display: flex;
    flex-direction: column;
    min-height: 100vh;
  }}
  header {{
    padding: .9rem 1.25rem;
    border-bottom: 1px solid var(--border);
    background: var(--panel);
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: .75rem;
  }}
  header h1 {{ margin: 0; font-size: 1.15rem; font-weight: 650; }}
  header p {{ margin: .15rem 0 0; color: var(--muted); font-size: .82rem; }}
  .stats {{ display: flex; flex-wrap: wrap; gap: .5rem; }}
  .stat {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: .3rem .6rem;
    font-size: .8rem;
  }}
  .stat strong {{ color: var(--accent); }}
  .stat.choke strong {{ color: var(--choke); }}
  .stat.kev strong {{ color: var(--kev); }}
  .toolbar {{
    padding: .6rem 1.25rem;
    border-bottom: 1px solid var(--border);
    background: #0b1220;
    display: flex;
    flex-wrap: wrap;
    gap: .65rem;
    align-items: center;
  }}
  .toolbar input[type="search"] {{
    background: var(--card);
    border: 1px solid var(--border);
    color: var(--text);
    border-radius: 6px;
    padding: .35rem .6rem;
    min-width: 190px;
  }}
  .group {{ display: flex; flex-wrap: wrap; align-items: center; gap: .35rem; font-size: .8rem; }}
  .group label {{
    display: inline-flex; align-items: center; gap: .25rem;
    background: var(--card); border: 1px solid var(--border);
    padding: .22rem .48rem; border-radius: 999px; cursor: pointer;
    user-select: none;
  }}
  button {{
    background: var(--card);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: .28rem .6rem;
    cursor: pointer;
    font-size: .8rem;
  }}
  button:hover {{ border-color: var(--accent); }}
  .choke-bar {{
    padding: .4rem 1.25rem;
    background: #17121b;
    border-bottom: 1px solid var(--border);
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: .4rem;
    font-size: .78rem;
  }}
  .pill {{
    background: rgba(249,115,22,.16);
    border: 1px solid rgba(249,115,22,.55);
    color: #fdba74;
    border-radius: 999px;
    padding: .15rem .55rem;
    cursor: pointer;
  }}
  main {{
    flex: 1;
    display: grid;
    grid-template-columns: 1fr 330px;
    min-height: 560px;
  }}
  @media (max-width: 960px) {{
    main {{ grid-template-columns: 1fr; }}
  }}
  .canvas-wrap {{
    position: relative;
    overflow: hidden;
    background: radial-gradient(circle at 20% 10%, #172033, #0b1220 75%);
    min-height: 540px;
  }}
  svg#graph {{
    width: 100%;
    height: 100%;
    min-height: 540px;
    cursor: grab;
    display: block;
  }}
  svg#graph:active {{ cursor: grabbing; }}
  .col-label {{
    fill: #64748b;
    font-size: 11px;
    font-weight: 600;
    letter-spacing: .06em;
    text-transform: uppercase;
  }}
  .edge {{
    stroke: #475569;
    stroke-width: 1.4;
    fill: none;
    opacity: .62;
    transition: opacity .15s, stroke .15s;
  }}
  .edge.active {{ stroke: #38bdf8; stroke-width: 2.4; opacity: 1; }}
  .edge.dim {{ opacity: .08; }}
  .edge-label {{
    fill: #94a3b8;
    font-size: 9px;
    pointer-events: none;
  }}
  .node {{ cursor: pointer; transition: opacity .15s; }}
  .node.dim {{ opacity: .14; }}
  .node text {{
    fill: #f1f5f9;
    font-size: 11px;
    font-weight: 500;
    pointer-events: none;
  }}
  .node .sub {{
    fill: #cbd5e1;
    font-size: 9.5px;
  }}
  .node .choke-ring {{
    fill: none;
    stroke: var(--choke);
    stroke-width: 2.4;
    stroke-dasharray: 5 3;
  }}
  aside {{
    border-left: 1px solid var(--border);
    background: var(--panel);
    padding: .9rem 1rem;
    overflow-y: auto;
    max-height: 760px;
  }}
  aside h2 {{ font-size: .95rem; margin: 0 0 .5rem; }}
  .kv {{ display: grid; grid-template-columns: 115px 1fr; gap: .25rem .5rem; font-size: .82rem; margin: .4rem 0; }}
  .kv dt {{ color: var(--muted); }}
  .kv dd {{ margin: 0; word-break: break-word; }}
  .badge {{
    display: inline-block; padding: .1rem .42rem; border-radius: 4px;
    font-size: .72rem; font-weight: 600; text-transform: uppercase;
  }}
  .badge-kev {{ background: rgba(239,68,68,.22); color: #fca5a5; border: 1px solid rgba(239,68,68,.6); }}
  .badge-choke {{ background: rgba(249,115,22,.22); color: #fdba74; border: 1px solid rgba(249,115,22,.6); }}
  .conn-list {{ list-style: none; padding: 0; margin: .4rem 0 0; font-size: .8rem; }}
  .conn-list li {{ padding: .22rem 0; border-bottom: 1px solid #1e293b; cursor: pointer; }}
  .conn-list li:hover {{ color: var(--accent); }}
  .legend {{
    display: flex; flex-wrap: wrap; gap: .45rem;
    padding: .5rem 1.25rem; border-top: 1px solid var(--border);
    background: var(--panel); font-size: .76rem; color: var(--muted);
  }}
  .dot {{ display: inline-block; width: 10px; height: 10px; border-radius: 3px; margin-right: .25rem; vertical-align: middle; }}
  details {{
    border-top: 1px solid var(--border);
    padding: .5rem 1.25rem;
    background: #0b1220;
  }}
  details pre {{
    white-space: pre-wrap;
    word-break: break-word;
    max-height: 260px;
    overflow: auto;
    font-size: 11.5px;
    background: #020617;
    padding: .75rem;
    border-radius: 6px;
    border: 1px solid var(--border);
  }}
</style>
</head>
<body>
<header>
  <div>
    <h1>Attack Path Graph (Offline / Sin CDN)</h1>
    <p>Modo conservador: las relaciones representan asociaciones de evidencia y requieren revisión humana.</p>
  </div>
  <div class="stats">
    <span class="stat">Nodos: <strong id="s-nodes">{total_nodes}</strong></span>
    <span class="stat">Relaciones: <strong id="s-edges">{total_edges}</strong></span>
    <span class="stat choke">Choke points: <strong id="s-chokes">{choke_count}</strong></span>
    <span class="stat kev">KEV listados: <strong id="s-kev">{kev_count}</strong></span>
  </div>
</header>
<div class="toolbar">
  <input id="search" type="search" placeholder="Buscar ID, CVE, CWE, ATT&amp;CK…">
  <div class="group" id="sev-filters">
    <span>Severidad:</span>
    <label><input type="checkbox" value="critical" checked> critical</label>
    <label><input type="checkbox" value="high" checked> high</label>
    <label><input type="checkbox" value="medium" checked> medium</label>
    <label><input type="checkbox" value="low" checked> low</label>
    <label><input type="checkbox" value="info" checked> info</label>
    <label><input type="checkbox" value="not_determined" checked> n/d</label>
  </div>
  <div class="group" id="type-filters">
    <span>Capas:</span>
    <label><input type="checkbox" value="asset" checked> Activo</label>
    <label><input type="checkbox" value="finding" checked> Hallazgo</label>
    <label><input type="checkbox" value="cwe" checked> CWE</label>
    <label><input type="checkbox" value="capec" checked> CAPEC</label>
    <label><input type="checkbox" value="attack" checked> ATT&amp;CK</label>
  </div>
  <div class="group">
    <label><input type="checkbox" id="kev-only"> Solo KEV</label>
    <label><input type="checkbox" id="choke-only"> Solo choke points</label>
  </div>
  <div class="group">
    <button id="zoom-in" type="button">+</button>
    <button id="zoom-out" type="button">−</button>
    <button id="zoom-reset" type="button">Restablecer</button>
  </div>
</div>
<div class="choke-bar" id="choke-bar"></div>
<main>
  <div class="canvas-wrap">
    <svg id="graph" viewBox="0 0 1200 620" xmlns="http://www.w3.org/2000/svg">
      <defs>
        <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b"/>
        </marker>
        <marker id="arrow-active" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8"/>
        </marker>
      </defs>
      <g id="viewport">
        <g id="layer-cols"></g>
        <g id="layer-edges"></g>
        <g id="layer-nodes"></g>
      </g>
    </svg>
  </div>
  <aside id="inspector">
    <h2>Inspector de nodo</h2>
    <p style="color:var(--muted);font-size:.82rem;">Haz clic en cualquier nodo o choke point para inspeccionar evidencia, métricas topológicas y relaciones.</p>
  </aside>
</main>
<div class="legend">
  <span><i class="dot" style="background:var(--type-asset)"></i>Activo</span>
  <span><i class="dot" style="background:var(--sev-critical)"></i>Critical</span>
  <span><i class="dot" style="background:var(--sev-high)"></i>High</span>
  <span><i class="dot" style="background:var(--sev-medium)"></i>Medium</span>
  <span><i class="dot" style="background:var(--sev-low)"></i>Low</span>
  <span><i class="dot" style="background:var(--type-cwe)"></i>CWE</span>
  <span><i class="dot" style="background:var(--type-capec)"></i>CAPEC</span>
  <span><i class="dot" style="background:var(--type-attack)"></i>MITRE ATT&amp;CK</span>
  <span><i class="dot" style="background:transparent;border:2px dashed var(--choke)"></i>Choke point</span>
</div>
<details>
  <summary style="cursor:pointer;font-size:.82rem;color:var(--muted);">Ver JSON completo del grafo</summary>
  <pre id="raw-json"></pre>
</details>
<script>
const GRAPH = JSON.parse({json.dumps(payload)});
const SVG_NS = "http://www.w3.org/2000/svg";
const COLUMNS = [
  {{ type: "asset", title: "Activos", x: 110 }},
  {{ type: "finding", title: "Hallazgos", x: 360 }},
  {{ type: "cwe", title: "CWE", x: 630 }},
  {{ type: "capec", title: "CAPEC", x: 870 }},
  {{ type: "attack", title: "MITRE ATT&CK", x: 1110 }},
];
const SEV_COLORS = {{
  critical: "#dc2626", high: "#ea580c", medium: "#eab308",
  low: "#22c55e", info: "#38bdf8", not_determined: "#64748b"
}};
const TYPE_COLORS = {{
  asset: "#0ea5e9", finding: "#64748b", cwe: "#a855f7",
  capec: "#ec4899", attack: "#f43f5e"
}};

function el(tag, attrs, parent) {{
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs || {{}})) {{
    node.setAttribute(k, String(v));
  }}
  if (parent) parent.appendChild(node);
  return node;
}}
function esc(x) {{
  return String(x ?? "").replace(/[&<>\"']/g, c => ({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}}[c]));
}}
function trunc(s, n) {{
  const str = String(s ?? "");
  return str.length > n ? str.slice(0, n - 1) + "…" : str;
}}
function nodeColor(n) {{
  if (n.type === "finding") return SEV_COLORS[n.severity] || SEV_COLORS.not_determined;
  return TYPE_COLORS[n.type] || "#64748b";
}}

const nodes = GRAPH.nodes || [];
const edges = GRAPH.edges || [];
const nodeMap = new Map(nodes.map(n => [n.id, n]));
const chokePoints = GRAPH.choke_points || [];

document.getElementById("raw-json").textContent = JSON.stringify(GRAPH, null, 2);

const chokeBar = document.getElementById("choke-bar");
if (chokePoints.length === 0) {{
  chokeBar.innerHTML = "<span style='color:var(--muted)'>Choke points detectados: ninguno (sin nodos puente con grado/intermediación relevante).</span>";
}} else {{
  chokeBar.innerHTML = "<strong style='color:#fdba74'>Choke points:</strong> " +
    chokePoints.slice(0, 8).map(cp =>
      `<span class="pill" data-id="${{esc(cp.id)}}" title="${{esc(cp.reason)}}">${{esc(cp.id)}} (${{cp.choke_score.toFixed(2)}})</span>`
    ).join(" ");
  chokeBar.querySelectorAll(".pill").forEach(p => {{
    p.addEventListener("click", () => selectNode(p.dataset.id));
  }});
}}

// Layout by column
const buckets = Object.fromEntries(COLUMNS.map(c => [c.type, []]));
for (const n of nodes) {{
  (buckets[n.type] || buckets.finding).push(n);
}}
let maxRows = 1;
for (const c of COLUMNS) {{
  const list = buckets[c.type];
  list.sort((a, b) => (b.choke_score || 0) - (a.choke_score || 0) || String(a.id).localeCompare(String(b.id)));
  if (list.length > maxRows) maxRows = list.length;
}}
const rowH = 74;
const topPad = 70;
const svgH = Math.max(520, topPad + maxRows * rowH + 60);
const svg = document.getElementById("graph");
svg.setAttribute("viewBox", `0 0 1240 ${{svgH}}`);

const pos = new Map();
for (const c of COLUMNS) {{
  const list = buckets[c.type];
  const totalH = Math.max(1, list.length - 1) * rowH;
  const startY = topPad + (svgH - topPad - 60 - totalH) / 2;
  list.forEach((n, i) => {{
    pos.set(n.id, {{ x: c.x, y: list.length === 1 ? topPad + 180 : startY + i * rowH }});
  }});
}}

const layerCols = document.getElementById("layer-cols");
const layerEdges = document.getElementById("layer-edges");
const layerNodes = document.getElementById("layer-nodes");

for (const c of COLUMNS) {{
  const t = el("text", {{ x: c.x, y: 30, "text-anchor": "middle", class: "col-label" }}, layerCols);
  t.textContent = `${{c.title}} (${{buckets[c.type].length}})`;
}}

const W = 186, H = 44;
const edgeEls = [];
for (const e of edges) {{
  const p1 = pos.get(e.from);
  const p2 = pos.get(e.to);
  if (!p1 || !p2) continue;
  const x1 = p1.x + (p2.x >= p1.x ? W / 2 : -W / 2);
  const x2 = p2.x + (p2.x >= p1.x ? -W / 2 : W / 2);
  const cx = (x1 + x2) / 2;
  const d = `M ${{x1}} ${{p1.y}} C ${{cx}} ${{p1.y}}, ${{cx}} ${{p2.y}}, ${{x2}} ${{p2.y}}`;
  const path = el("path", {{ d, class: "edge", "marker-end": "url(#arrow)" }}, layerEdges);
  edgeEls.push({{ edge: e, el: path }});
}}

const nodeEls = new Map();
for (const n of nodes) {{
  const p = pos.get(n.id);
  if (!p) continue;
  const g = el("g", {{ class: "node", transform: `translate(${{p.x - W / 2}}, ${{p.y - H / 2}})` }}, layerNodes);
  if (n.is_choke_point) {{
    el("rect", {{ x: -4, y: -4, width: W + 8, height: H + 8, rx: 11, class: "choke-ring" }}, g);
  }}
  el("rect", {{
    x: 0, y: 0, width: W, height: H, rx: 8,
    fill: "#1e293b", stroke: nodeColor(n), "stroke-width": 2
  }}, g);
  el("rect", {{
    x: 0, y: 0, width: 7, height: H, rx: 3, fill: nodeColor(n)
  }}, g);
  const titleText = el("text", {{ x: 14, y: 18 }}, g);
  titleText.textContent = trunc(n.label || n.id, 24);
  const subParts = [n.type.toUpperCase()];
  if (n.type === "finding" && n.severity) subParts.push(n.severity);
  if (n.kev_status === "listed") subParts.push("KEV");
  if (n.is_choke_point) subParts.push("CHOKE");
  const subText = el("text", {{ x: 14, y: 34, class: "sub" }}, g);
  subText.textContent = subParts.join(" · ");
  g.addEventListener("click", (ev) => {{ ev.stopPropagation(); selectNode(n.id); }});
  nodeEls.set(n.id, g);
}}

let selectedId = null;
function selectNode(id) {{
  selectedId = id;
  const n = nodeMap.get(id);
  if (!n) return;
  const incident = edges.filter(e => e.from === id || e.to === id);
  const neighbors = new Set([id, ...incident.map(e => e.from), ...incident.map(e => e.to)]);
  for (const [nid, g] of nodeEls.entries()) {{
    g.classList.toggle("dim", !neighbors.has(nid));
  }}
  for (const item of edgeEls) {{
    const active = item.edge.from === id || item.edge.to === id;
    item.el.classList.toggle("active", active);
    item.el.classList.toggle("dim", !active);
    item.el.setAttribute("marker-end", active ? "url(#arrow-active)" : "url(#arrow)");
  }}
  const badges = [];
  if (n.kev_status === "listed") badges.push('<span class="badge badge-kev">KEV listado</span>');
  if (n.is_choke_point) badges.push('<span class="badge badge-choke">Choke point</span>');
  const fields = [
    ["ID", n.id],
    ["Tipo", n.type],
    ["Severidad", n.severity || "—"],
    ["Confianza", n.confidence || "—"],
    ["Grado (in/out)", `${{n.degree ?? 0}} (${{n.in_degree ?? 0}} / ${{n.out_degree ?? 0}})`],
    ["Intermediación", n.betweenness ?? 0],
    ["Articulación", n.is_articulation_point ? "Sí" : "No"],
    ["Choke score", n.choke_score ?? 0],
  ];
  if (n.cvss_score != null) fields.push(["CVSS", n.cvss_score]);
  if (n.epss_score != null) fields.push(["EPSS", n.epss_score]);
  if (n.ssvc_decision) fields.push(["SSVC", n.ssvc_decision]);
  if (n.sla_target_date) fields.push(["SLA objetivo", n.sla_target_date]);
  if (n.exposure) fields.push(["Exposición", n.exposure]);
  if (n.criticality) fields.push(["Criticidad", n.criticality]);
  if (n.tactic) fields.push(["Táctica ATT&CK", n.tactic]);
  if (n.cves && n.cves.length) fields.push(["CVEs", n.cves.join(", ")]);

  const inspector = document.getElementById("inspector");
  inspector.innerHTML = `
    <h2>${{esc(n.label || n.id)}}</h2>
    <div style="display:flex;gap:.35rem;flex-wrap:wrap;margin-bottom:.5rem;">${{badges.join("")}}</div>
    <dl class="kv">${{fields.map(([k, v]) => `<dt>${{esc(k)}}</dt><dd>${{esc(v)}}</dd>`).join("")}}</dl>
    <h2 style="margin-top:1rem;">Conexiones (${{incident.length}})</h2>
    <ul class="conn-list">
      ${{incident.map(e => {{
        const other = e.from === id ? e.to : e.from;
        const dir = e.from === id ? "→" : "←";
        return `<li data-id="${{esc(other)}}">${{dir}} <strong>${{esc(e.relationship)}}</strong>: ${{esc(other)}}</li>`;
      }}).join("")}}
    </ul>
  `;
  inspector.querySelectorAll("li[data-id]").forEach(li => {{
    li.addEventListener("click", () => selectNode(li.dataset.id));
  }});
}}

svg.addEventListener("click", () => {{
  selectedId = null;
  applyFilters();
}});

function applyFilters() {{
  const query = document.getElementById("search").value.trim().toLowerCase();
  const allowedSevs = new Set([...document.querySelectorAll("#sev-filters input:checked")].map(i => i.value));
  const allowedTypes = new Set([...document.querySelectorAll("#type-filters input:checked")].map(i => i.value));
  const kevOnly = document.getElementById("kev-only").checked;
  const chokeOnly = document.getElementById("choke-only").checked;

  const visible = new Set();
  for (const n of nodes) {{
    if (!allowedTypes.has(n.type)) continue;
    if (n.type === "finding" && !allowedSevs.has(n.severity || "not_determined")) continue;
    if (kevOnly && n.kev_status !== "listed") continue;
    if (chokeOnly && !n.is_choke_point) continue;
    if (query) {{
      const hay = [n.id, n.label, n.type, n.tactic, (n.cves || []).join(" ")].join(" ").toLowerCase();
      if (!hay.includes(query)) continue;
    }}
    visible.add(n.id);
  }}
  for (const [nid, g] of nodeEls.entries()) {{
    g.style.display = visible.has(nid) ? "" : "none";
    g.classList.remove("dim");
  }}
  for (const item of edgeEls) {{
    const show = visible.has(item.edge.from) && visible.has(item.edge.to);
    item.el.style.display = show ? "" : "none";
    item.el.classList.remove("active", "dim");
    item.el.setAttribute("marker-end", "url(#arrow)");
  }}
}}

document.querySelectorAll(".toolbar input").forEach(inp => {{
  inp.addEventListener("input", applyFilters);
  inp.addEventListener("change", applyFilters);
}});

// Pan & Zoom
const vp = document.getElementById("viewport");
let scale = 1, tx = 0, ty = 0, dragging = false, sx = 0, sy = 0;
function updateTransform() {{
  vp.setAttribute("transform", `translate(${{tx}}, ${{ty}}) scale(${{scale}})`);
}}
document.getElementById("zoom-in").addEventListener("click", () => {{ scale = Math.min(3, scale * 1.2); updateTransform(); }});
document.getElementById("zoom-out").addEventListener("click", () => {{ scale = Math.max(0.35, scale / 1.2); updateTransform(); }});
document.getElementById("zoom-reset").addEventListener("click", () => {{ scale = 1; tx = 0; ty = 0; updateTransform(); }});
svg.addEventListener("wheel", (ev) => {{
  ev.preventDefault();
  scale = Math.max(0.35, Math.min(3, scale * (ev.deltaY < 0 ? 1.1 : 0.9)));
  updateTransform();
}}, {{ passive: false }});
svg.addEventListener("mousedown", (ev) => {{
  if (ev.target.closest(".node")) return;
  dragging = true; sx = ev.clientX - tx; sy = ev.clientY - ty;
}});
window.addEventListener("mousemove", (ev) => {{
  if (!dragging) return;
  tx = ev.clientX - sx; ty = ev.clientY - sy; updateTransform();
}});
window.addEventListener("mouseup", () => {{ dragging = false; }});

applyFilters();
</script>
</body>
</html>
"""
    path.write_text(page, encoding="utf-8")


def write_graph(doc: dict[str, Any], output: pathlib.Path) -> dict[str, Any]:
    output.mkdir(parents=True, exist_ok=True)
    graph = build_graph(doc)
    (output / "graph.json").write_text(json.dumps(graph, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (output / "graph.mmd").write_text(mermaid(graph), encoding="utf-8")
    html_report(graph, output / "graph.html")
    return {
        "status": "generated",
        "output": str(output),
        "nodes": len(graph["nodes"]),
        "edges": len(graph["edges"]),
        "choke_points": len(graph["choke_points"]),
        "network_used": False,
    }
