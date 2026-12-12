"""Attack Path Graph conservador y offline."""
from __future__ import annotations
import html
import json
import pathlib
from typing import Any


def build_graph(doc: dict[str, Any]) -> dict[str, Any]:
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    assets = doc.get("asset_context", [])
    if not isinstance(assets, list):
        assets = []
    for asset in assets:
        if isinstance(asset, str):
            asset_id = asset
            label = asset
        else:
            asset_id = str(asset.get("asset_id") or asset.get("hostname") or asset.get("ip") or "asset-unknown")
            label = str(asset.get("hostname") or asset.get("ip") or asset_id)
        nodes.append({"id": asset_id, "type": "asset", "label": label, "confidence": "source"})
    for finding in doc.get("findings", []):
        if not isinstance(finding, dict):
            continue
        finding_id = str(finding.get("finding_id") or f"finding-{len(nodes)}")
        nodes.append({"id": finding_id, "type": "finding", "label": str(finding.get("title") or finding_id), "severity": finding.get("severity", "not_determined"), "confidence": finding.get("confidence", "low")})
        refs = finding.get("asset_refs") or finding.get("asset") or []
        if isinstance(refs, (str, dict)):
            refs = [refs]
        for ref in refs:
            ref_id = str(ref.get("asset_id") if isinstance(ref, dict) else ref)
            edges.append({"from": ref_id, "to": finding_id, "relationship": "has-finding", "evidence": finding.get("source_refs", []), "confidence": finding.get("confidence", "low")})
    return {"schema_version": "1.0", "mode": "conservative-offline", "nodes": nodes, "edges": edges, "limitations": ["Las relaciones representan asociaciones de evidencia; no demuestran una ruta explotable ni atribución."]}


def mermaid(graph: dict[str, Any]) -> str:
    lines = ["flowchart LR"]
    for node in graph["nodes"]:
        label = str(node["label"]).replace('"', "'")
        lines.append(f'  {node["id"].replace("-", "_")}["{label}"]')
    for edge in graph["edges"]:
        lines.append(f'  {edge["from"].replace("-", "_")} -->|{edge["relationship"]}| {edge["to"].replace("-", "_")}')
    return "\n".join(lines) + "\n"


def html_report(graph: dict[str, Any], path: pathlib.Path) -> None:
    payload = json.dumps(graph, ensure_ascii=False).replace("</", "<\\/")
    page = f"""<!doctype html><html lang=\"es\"><meta charset=\"utf-8\"><title>Attack Path Graph</title><style>body{{font:15px system-ui;margin:2rem}}pre{{white-space:pre-wrap}}</style><h1>Attack Path Graph</h1><p>Modo conservador offline; las relaciones requieren revisión humana.</p><pre id=\"graph\"></pre><script>const data=JSON.parse({json.dumps(payload)});document.querySelector('#graph').textContent=JSON.stringify(data,null,2);</script>"""
    path.write_text(page, encoding="utf-8")


def write_graph(doc: dict[str, Any], output: pathlib.Path) -> dict[str, Any]:
    output.mkdir(parents=True, exist_ok=True)
    graph = build_graph(doc)
    (output / "graph.json").write_text(json.dumps(graph, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (output / "graph.mmd").write_text(mermaid(graph), encoding="utf-8")
    html_report(graph, output / "graph.html")
    return {"status": "generated", "output": str(output), "nodes": len(graph["nodes"]), "edges": len(graph["edges"]), "network_used": False}
