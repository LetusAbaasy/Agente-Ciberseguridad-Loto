"""Attack Path Graph interactivo, conservador y offline (SVG sin CDN)."""
from __future__ import annotations

import collections
import heapq
import html
import json
import pathlib
import re
from typing import Any

NODE_TYPES = ("asset", "finding", "cwe", "capec", "attack", "identity")
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info", "not_determined")
IDENTITY_PROVIDERS = ("ad", "aws", "azure", "gcp", "generic")

AD_ESCALATION_EDGES = frozenset({
    "memberof",
    "adminto",
    "hassession",
    "genericall",
    "genericwrite",
    "writedacl",
    "writeowner",
    "forcechangepassword",
    "dcsync",
    "getchangesall",
    "getchanges",
    "owns",
    "addmember",
    "addself",
    "allowedtodelegate",
    "allowedtoact",
    "canrdp",
    "canpsremote",
    "sqladmin",
    "readlaps",
    "readlaps_password",
    "readlapspassword",
    "readgmsapassword",
    "writeaccountrestrictions",
    "allextendedrights",
    "gplink",
    "gpocolink",
    "canexecdcom",
    "executesdcom",
    "addkeycredentiallink",
    "sync_laps_password",
    "synclapspassword",
})

AWS_ESCALATION_EDGES = frozenset({
    "assumerole",
    "stsassumerole",
    "passrole",
    "iampassrole",
    "attachrolepolicy",
    "attachuserpolicy",
    "attachgrouppolicy",
    "putrolepolicy",
    "putuserpolicy",
    "putgrouppolicy",
    "createpolicyversion",
    "setdefaultpolicyversion",
    "updateassumerolepolicy",
    "addusertogroup",
    "hasadminpolicy",
    "createaccesskey",
    "createservicekey",
    "updateloginprofile",
    "createloginprofile",
    "createlambdafunction",
    "invoke",
})

AZURE_ESCALATION_EDGES = frozenset({
    "roleassignment",
    "owner",
    "contributor",
    "useraccessadministrator",
    "globaladmin",
    "globaladministrator",
    "applicationowner",
    "approleassignment",
    "addpassword",
    "addkey",
    "hasmanagedidentity",
    "consentgrant",
    "privroleadmin",
    "privilegedroleadministrator",
    "delegatedpermissiongrant",
    "azmemberof",
    "azowns",
    "azglobaladmin",
    "azaddsecret",
    "azresetpassword",
    "azwebsitecontributor",
    "azlogicappcontributor",
    "azautomationcontributor",
})

GCP_ESCALATION_EDGES = frozenset({
    "impersonates",
    "serviceaccounttokencreator",
    "iamserviceaccounttokencreator",
    "serviceaccountkeyadmin",
    "iamserviceaccountkeyadmin",
    "serviceaccountuser",
    "iamserviceaccountuser",
    "projectiamadmin",
    "resourcemanagerprojectiamadmin",
    "setiampolicy",
    "rolesowner",
    "roleseditor",
    "actas",
    "bindrole",
    "grantrole",
})

_ESCALATION_BY_PROVIDER: dict[str, frozenset[str]] = {
    "ad": AD_ESCALATION_EDGES,
    "aws": AWS_ESCALATION_EDGES,
    "azure": AZURE_ESCALATION_EDGES,
    "gcp": GCP_ESCALATION_EDGES,
}
_ALL_ESCALATION_EDGES = (
    AD_ESCALATION_EDGES
    | AWS_ESCALATION_EDGES
    | AZURE_ESCALATION_EDGES
    | GCP_ESCALATION_EDGES
)


def _norm_rel(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.strip().lower())


def _infer_identity_provider(
    relationship: str,
    provider_hint: str | None = None,
    src_id: str = "",
    dst_id: str = "",
) -> str:
    hint = str(provider_hint or "").strip().lower()
    if hint in ("ad", "active_directory", "activedirectory", "bloodhound", "ldap", "kerberos"):
        return "ad"
    if hint in ("aws", "aws_iam", "iam_aws"):
        return "aws"
    if hint in ("azure", "entra", "entra_id", "azure_ad", "aad", "rbac"):
        return "azure"
    if hint in ("gcp", "google_cloud", "gcp_iam"):
        return "gcp"
    norm = _norm_rel(relationship)
    combined = f"{src_id} {dst_id}".lower()
    if "arn:aws:" in combined or norm in AWS_ESCALATION_EDGES:
        return "aws"
    if "roles/" in combined or "gserviceaccount.com" in combined or "projects/" in combined or norm in GCP_ESCALATION_EDGES:
        return "gcp"
    if (
        "subscriptions/" in combined
        or "entra" in combined
        or "onmicrosoft.com" in combined
        or norm in AZURE_ESCALATION_EDGES
    ):
        return "azure"
    if (
        "s-1-5-" in combined
        or "dc=" in combined
        or "\\" in src_id
        or "\\" in dst_id
        or norm in AD_ESCALATION_EDGES
    ):
        return "ad"
    return "generic"


def _is_escalation_edge(relationship: str, provider: str = "generic", explicit: bool | None = None) -> bool:
    if explicit is not None:
        return bool(explicit)
    norm = _norm_rel(relationship)
    if provider in _ESCALATION_BY_PROVIDER and norm in _ESCALATION_BY_PROVIDER[provider]:
        return True
    return norm in _ALL_ESCALATION_EDGES


def _infer_identity_kind(raw_kind: str | None, raw_id: str) -> str:
    kind = str(raw_kind or "").strip().lower()
    if kind:
        return kind
    low = raw_id.lower()
    if ":role/" in low or low.startswith("role:"):
        return "role"
    if ":user/" in low or low.startswith("user:"):
        return "user"
    if ":group/" in low or low.startswith("group:"):
        return "group"
    if ":policy/" in low or low.startswith("policy:"):
        return "policy"
    if "gserviceaccount.com" in low or "svc-" in low or "serviceaccount" in low:
        return "service_account"
    if low.endswith("$"):
        return "computer"
    return "principal"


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

    esc_deg: dict[str, int] = {nid: 0 for nid in node_map}
    for edge in edges:
        if edge.get("is_escalation"):
            src = edge["from"]
            dst = edge["to"]
            if src in esc_deg and dst in esc_deg and src != dst:
                esc_deg[src] += 1
                esc_deg[dst] += 1

    max_deg = max((len(adj[nid]) for nid in node_ids), default=1) or 1
    choke_points: list[dict[str, Any]] = []

    for nid, node in node_map.items():
        undir_deg = len(adj[nid])
        node_esc_deg = esc_deg[nid]
        betw = round((cb[nid] * scale) / norm, 4) if n_count > 2 else 0.0
        is_art = nid in art_points and undir_deg >= 2
        is_id_node = node.get("type") == "identity"
        esc_bonus = 0.1 if node_esc_deg >= 2 else 0.0
        score = round(min(1.0, betw * 0.6 + (undir_deg / max_deg) * 0.25 + (0.25 if is_art else 0.0) + esc_bonus), 4)
        is_choke = bool(
            is_art
            or betw >= 0.15
            or (undir_deg >= 3 and score >= 0.45)
            or (is_id_node and node_esc_deg >= 2)
        )
        is_id_choke = bool(is_choke and (is_id_node or node_esc_deg > 0))
        node["in_degree"] = in_deg[nid]
        node["out_degree"] = out_deg[nid]
        node["degree"] = undir_deg
        node["escalation_edges"] = node_esc_deg
        node["betweenness"] = betw
        node["is_articulation_point"] = is_art
        node["choke_score"] = score
        node["is_choke_point"] = is_choke
        node["is_identity_choke_point"] = is_id_choke
        if is_choke:
            reason_parts = []
            if is_art:
                reason_parts.append("punto de articulación")
            if betw >= 0.15:
                reason_parts.append(f"alta intermediación ({betw:.2f})")
            if undir_deg >= 3:
                reason_parts.append(f"alta conectividad (grado {undir_deg})")
            if is_id_choke:
                reason_parts.append(f"choke point de identidad ({node_esc_deg} aristas de escalación)")
            item: dict[str, Any] = {
                "id": nid,
                "type": node["type"],
                "label": node["label"],
                "degree": undir_deg,
                "in_degree": in_deg[nid],
                "out_degree": out_deg[nid],
                "escalation_edges": node_esc_deg,
                "betweenness": betw,
                "is_articulation_point": is_art,
                "choke_score": score,
                "is_identity_choke_point": is_id_choke,
                "reason": ", ".join(reason_parts) or "nodo conector",
            }
            if node.get("provider"):
                item["provider"] = node["provider"]
            if node.get("identity_kind"):
                item["identity_kind"] = node["identity_kind"]
            choke_points.append(item)

    choke_points.sort(key=lambda item: (-item["choke_score"], -item["betweenness"], -item["degree"], item["id"]))
    return choke_points


def _edge_attack_weight(edge: dict[str, Any], node_map: dict[str, dict[str, Any]]) -> float:
    """Peso estrictamente positivo para Dijkstra ponderado (menor = ruta más crítica)."""
    if edge.get("is_escalation"):
        return 1.0
    dst = node_map.get(str(edge.get("to") or ""), {})
    if dst.get("kev_status") == "listed":
        return 1.1
    sev = str(dst.get("severity") or "").lower()
    sev_weights = {
        "critical": 1.2,
        "high": 2.0,
        "medium": 3.0,
        "low": 4.0,
        "info": 5.0,
    }
    if sev in sev_weights:
        return sev_weights[sev]
    ntype = str(dst.get("type") or "")
    if ntype == "attack":
        return 1.5
    if ntype == "identity":
        return 1.8
    return 3.5


def shortest_critical_paths(
    graph: dict[str, Any],
    sources: list[str] | None = None,
    targets: list[str] | None = None,
    max_paths: int = 5,
) -> list[dict[str, Any]]:
    """Calcula las rutas críticas más cortas mediante Dijkstra ponderado (tolerante a ciclos)."""
    nodes = [n for n in graph.get("nodes", []) if isinstance(n, dict) and n.get("id")]
    edges = [e for e in graph.get("edges", []) if isinstance(e, dict) and e.get("from") and e.get("to")]
    node_map = {str(n["id"]): n for n in nodes}
    if not node_map or not edges:
        return []

    adj: dict[str, list[tuple[str, float, str]]] = {nid: [] for nid in node_map}
    in_deg: dict[str, int] = {nid: 0 for nid in node_map}
    out_deg: dict[str, int] = {nid: 0 for nid in node_map}
    for edge in edges:
        src = str(edge["from"])
        dst = str(edge["to"])
        if src not in node_map or dst not in node_map or src == dst:
            continue
        w = _edge_attack_weight(edge, node_map)
        rel = str(edge.get("relationship") or "rel")
        adj[src].append((dst, w, rel))
        out_deg[src] += 1
        in_deg[dst] += 1

    if sources is None:
        src_candidates = [
            nid
            for nid, n in node_map.items()
            if str(n.get("exposure") or "").lower() in {"external", "internet", "open"}
            or (n.get("type") == "identity" and in_deg[nid] == 0)
        ]
        if not src_candidates:
            src_candidates = [nid for nid in node_map if in_deg[nid] == 0 and out_deg[nid] > 0]
        src_list = src_candidates[:10]
    else:
        src_list = [s for s in sources if s in node_map]

    if targets is None:
        tgt_set = {
            nid
            for nid, n in node_map.items()
            if str(n.get("criticality") or "").lower() in {"mission_essential", "critical"}
            or n.get("type") == "attack"
            or bool(n.get("is_identity_choke_point"))
        }
        if not tgt_set:
            tgt_set = {nid for nid in node_map if out_deg[nid] == 0 and in_deg[nid] > 0}
    else:
        tgt_set = {t for t in targets if t in node_map}

    if not src_list or not tgt_set:
        return []

    found: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for start in src_list:
        dist: dict[str, float] = {start: 0.0}
        prev: dict[str, tuple[str, str]] = {}
        heap: list[tuple[float, str]] = [(0.0, start)]
        visited: set[str] = set()
        while heap:
            cost, u = heapq.heappop(heap)
            if u in visited:
                continue
            visited.add(u)
            if u in tgt_set and u != start and (start, u) not in seen_pairs:
                seen_pairs.add((start, u))
                path_nodes: list[str] = [u]
                path_rels: list[str] = []
                cur = u
                while cur in prev:
                    p_node, rel = prev[cur]
                    path_nodes.append(p_node)
                    path_rels.append(rel)
                    cur = p_node
                path_nodes.reverse()
                path_rels.reverse()
                found.append({
                    "source": start,
                    "target": u,
                    "weight": round(cost, 3),
                    "hops": len(path_nodes) - 1,
                    "nodes": path_nodes,
                    "relationships": path_rels,
                })
            for v, w, rel in adj[u]:
                new_cost = cost + w
                if v not in dist or new_cost < dist[v]:
                    dist[v] = new_cost
                    prev[v] = (u, rel)
                    heapq.heappush(heap, (new_cost, v))

    found.sort(key=lambda p: (p["weight"], p["hops"], p["source"], p["target"]))
    return found[: max(1, int(max_paths))]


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

    def add_edge(
        src: str,
        dst: str,
        relationship: str,
        evidence: list[Any],
        confidence: str,
        *,
        provider: str | None = None,
        is_escalation: bool | None = None,
    ) -> None:
        key = (src, dst, relationship)
        if key in seen_edges:
            return
        seen_edges.add(key)
        edge: dict[str, Any] = {
            "from": src,
            "to": dst,
            "relationship": relationship,
            "evidence": list(evidence or []),
            "confidence": confidence or "low",
        }
        if provider:
            edge["provider"] = provider
        if is_escalation:
            edge["is_escalation"] = True
        edges.append(edge)

    def add_identity_node(
        ident_id: str,
        label: str | None = None,
        provider: str | None = None,
        identity_kind: str | None = None,
        privileged: bool | None = None,
        confidence: str = "source",
        extra: dict[str, Any] | None = None,
    ) -> None:
        prov = _infer_identity_provider("", provider, ident_id, "")
        kind = _infer_identity_kind(identity_kind, ident_id)
        node: dict[str, Any] = {
            "id": ident_id,
            "type": "identity",
            "label": label or ident_id,
            "provider": prov,
            "identity_kind": kind,
            "confidence": confidence,
        }
        if privileged is not None:
            node["privileged"] = bool(privileged)
        if extra:
            for k, v in extra.items():
                if v not in (None, "", []):
                    node[k] = v
        add_node(node)

    def ingest_identity_relation(
        rel_obj: dict[str, Any],
        default_evidence: list[Any] | None = None,
        default_provider: str | None = None,
    ) -> None:
        src = str(rel_obj.get("from") or rel_obj.get("source") or rel_obj.get("src") or "").strip()
        dst = str(rel_obj.get("to") or rel_obj.get("target") or rel_obj.get("dst") or "").strip()
        rel = str(rel_obj.get("relationship") or rel_obj.get("edge") or rel_obj.get("type") or rel_obj.get("right") or "").strip()
        if not src or not dst or not rel:
            return
        prov = _infer_identity_provider(rel, rel_obj.get("provider") or rel_obj.get("platform") or default_provider, src, dst)
        esc_raw = rel_obj.get("privilege_escalation")
        if esc_raw is None:
            esc_raw = rel_obj.get("is_escalation")
        is_esc = _is_escalation_edge(rel, prov, explicit=bool(esc_raw) if esc_raw is not None else None)
        ev = rel_obj.get("evidence") or rel_obj.get("source_refs") or default_evidence or []
        if isinstance(ev, str):
            ev = [ev]
        conf = str(rel_obj.get("confidence") or "high").strip().lower()

        src_type = str(rel_obj.get("source_type") or rel_obj.get("from_type") or "identity").strip().lower()
        dst_type = str(rel_obj.get("target_type") or rel_obj.get("to_type") or "identity").strip().lower()
        src_label = str(rel_obj.get("source_label") or rel_obj.get("from_label") or src).strip()
        dst_label = str(rel_obj.get("target_label") or rel_obj.get("to_label") or dst).strip()

        if src not in nodes_by_id:
            if src_type == "asset":
                add_node({"id": src, "type": "asset", "label": src_label, "confidence": conf})
            else:
                add_identity_node(
                    src,
                    label=src_label,
                    provider=prov,
                    identity_kind=rel_obj.get("source_kind") or (None if src_type == "identity" else src_type),
                    privileged=rel_obj.get("source_privileged"),
                    confidence=conf,
                )
        if dst not in nodes_by_id:
            if dst_type == "asset":
                add_node({"id": dst, "type": "asset", "label": dst_label, "confidence": conf})
            else:
                add_identity_node(
                    dst,
                    label=dst_label,
                    provider=prov,
                    identity_kind=rel_obj.get("target_kind") or (None if dst_type == "identity" else dst_type),
                    privileged=rel_obj.get("target_privileged"),
                    confidence=conf,
                )
        add_edge(src, dst, rel, list(ev), conf, provider=prov, is_escalation=is_esc)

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
        raw_meta = finding.get("vulnerability_metadata")
        meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
        raw_cvss = meta.get("cvss")
        cvss_obj: dict[str, Any] = raw_cvss if isinstance(raw_cvss, dict) else {}
        raw_epss = meta.get("epss")
        epss_obj: dict[str, Any] = raw_epss if isinstance(raw_epss, dict) else {}
        raw_kev = meta.get("kev")
        kev_obj: dict[str, Any] = raw_kev if isinstance(raw_kev, dict) else {}
        raw_cve = meta.get("cve")
        cve_obj: dict[str, Any] = raw_cve if isinstance(raw_cve, dict) else {}
        raw_cwe = meta.get("cwe")
        cwe_obj: dict[str, Any] = raw_cwe if isinstance(raw_cwe, dict) else {}
        raw_reporting = finding.get("reporting")
        reporting: dict[str, Any] = raw_reporting if isinstance(raw_reporting, dict) else {}
        raw_ssvc = reporting.get("ssvc")
        ssvc_obj: dict[str, Any] = raw_ssvc if isinstance(raw_ssvc, dict) else {}
        raw_gov = reporting.get("governance")
        gov_obj: dict[str, Any] = raw_gov if isinstance(raw_gov, dict) else {}
        raw_sla = gov_obj.get("sla")
        sla_obj: dict[str, Any] = raw_sla if isinstance(raw_sla, dict) else {}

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

        finding_ident_refs = finding.get("identity_refs") or []
        if isinstance(finding_ident_refs, (str, dict)):
            finding_ident_refs = [finding_ident_refs]
        for iref in finding_ident_refs:
            if isinstance(iref, dict):
                iid = str(iref.get("id") or iref.get("identity_id") or iref.get("principal") or "").strip()
                ilabel = str(iref.get("label") or iref.get("name") or iid).strip()
                iprov = iref.get("provider") or iref.get("platform")
                ikind = iref.get("identity_kind") or iref.get("kind")
                ipriv = iref.get("privileged")
            else:
                iid = str(iref).strip()
                ilabel = iid
                iprov = None
                ikind = None
                ipriv = None
            if not iid:
                continue
            add_identity_node(iid, label=ilabel, provider=iprov, identity_kind=ikind, privileged=ipriv, confidence=confidence)
            add_edge(iid, finding_id, "exposed-by-finding", source_refs, confidence, provider=_infer_identity_provider("", iprov, iid, ""))

        raw_src_rec = finding.get("source_record")
        src_rec: dict[str, Any] = raw_src_rec if isinstance(raw_src_rec, dict) else {}
        for rel_list in (finding.get("identity_relations"), src_rec.get("identity_relations")):
            if isinstance(rel_list, list):
                for rel_obj in rel_list:
                    if isinstance(rel_obj, dict):
                        ingest_identity_relation(rel_obj, default_evidence=source_refs)

    # Top-level identities (AD, AWS, Azure/Entra, GCP)
    identities = doc.get("identities", [])
    if isinstance(identities, list):
        for ident in identities:
            if not isinstance(ident, dict):
                continue
            iid = str(ident.get("id") or ident.get("identity_id") or ident.get("arn") or ident.get("principal") or "").strip()
            if not iid:
                continue
            ilabel = str(ident.get("label") or ident.get("name") or ident.get("display_name") or iid).strip()
            iprov = ident.get("provider") or ident.get("platform")
            ikind = ident.get("identity_kind") or ident.get("kind") or ident.get("type")
            extra_attrs = {
                k: ident.get(k)
                for k in ("domain", "tenant_id", "account_id", "project_id", "admin_count")
                if ident.get(k) not in (None, "", [])
            }
            add_identity_node(
                iid,
                label=ilabel,
                provider=iprov,
                identity_kind=ikind,
                privileged=ident.get("privileged"),
                confidence=str(ident.get("confidence") or "source").lower(),
                extra=extra_attrs,
            )
            asset_refs = ident.get("asset_refs") or []
            if isinstance(asset_refs, (str, dict)):
                asset_refs = [asset_refs]
            for aref in asset_refs:
                aid = str(aref.get("asset_id") if isinstance(aref, dict) else aref).strip()
                if not aid:
                    continue
                if aid not in nodes_by_id:
                    add_node({"id": aid, "type": "asset", "label": aid, "confidence": "inferred-ref"})
                add_edge(iid, aid, "can-access-asset", ident.get("source_refs") or [], "medium", provider=_infer_identity_provider("", iprov, iid, aid))

    # Top-level identity privilege-escalation relations
    identity_relations = doc.get("identity_relations", [])
    if isinstance(identity_relations, list):
        for rel_obj in identity_relations:
            if isinstance(rel_obj, dict):
                ingest_identity_relation(rel_obj)

    # BloodHound-style export ingestion (nodes/edges or SharpHound data entries)
    bh = doc.get("bloodhound")
    if isinstance(bh, dict):
        bh_nodes = bh.get("nodes")
        if isinstance(bh_nodes, list):
            for bn in bh_nodes:
                if not isinstance(bn, dict):
                    continue
                props = bn.get("properties") or bn.get("Properties") or {}
                if not isinstance(props, dict):
                    props = {}
                bid = str(bn.get("id") or bn.get("ObjectIdentifier") or props.get("objectid") or props.get("name") or "").strip()
                if not bid:
                    continue
                blabel = str(bn.get("label") or props.get("name") or props.get("samaccountname") or bid).strip()
                bkind = str(bn.get("kind") or bn.get("type") or (bn.get("kinds") or ["principal"])[0] if isinstance(bn.get("kinds"), list) and bn.get("kinds") else "principal").lower()
                add_identity_node(
                    bid,
                    label=blabel,
                    provider="ad",
                    identity_kind=bkind,
                    privileged=bool(props.get("admincount") or props.get("highvalue") or bn.get("privileged")),
                    confidence="source",
                )
        bh_edges = bh.get("edges")
        if isinstance(bh_edges, list):
            for be in bh_edges:
                if isinstance(be, dict):
                    ingest_identity_relation(be, default_provider="ad")
        bh_data = bh.get("data")
        if isinstance(bh_data, list):
            for entry in bh_data:
                if not isinstance(entry, dict):
                    continue
                props = entry.get("Properties") or entry.get("properties") or {}
                if not isinstance(props, dict):
                    props = {}
                oid = str(entry.get("ObjectIdentifier") or props.get("objectid") or props.get("name") or "").strip()
                if not oid:
                    continue
                olabel = str(props.get("name") or props.get("samaccountname") or oid).strip()
                add_identity_node(
                    oid,
                    label=olabel,
                    provider="ad",
                    identity_kind=str(entry.get("kind") or entry.get("type") or "principal").lower(),
                    privileged=bool(props.get("admincount") or props.get("highvalue")),
                    confidence="source",
                )
                for ace in entry.get("Aces") or []:
                    if not isinstance(ace, dict):
                        continue
                    principal = str(ace.get("PrincipalSID") or ace.get("principal") or "").strip()
                    right = str(ace.get("RightName") or ace.get("right") or "").strip()
                    if principal and right:
                        ingest_identity_relation(
                            {"from": principal, "to": oid, "relationship": right, "provider": "ad", "evidence": ["bloodhound-ace"]},
                            default_provider="ad",
                        )
                for member in entry.get("Members") or []:
                    if not isinstance(member, dict):
                        continue
                    msid = str(member.get("ObjectIdentifier") or member.get("MemberId") or "").strip()
                    if msid:
                        ingest_identity_relation(
                            {"from": msid, "to": oid, "relationship": "MemberOf", "provider": "ad", "evidence": ["bloodhound-member"]},
                            default_provider="ad",
                        )
                for sess in entry.get("Sessions") or []:
                    if not isinstance(sess, dict):
                        continue
                    usid = str(sess.get("UserSID") or sess.get("UserId") or "").strip()
                    if usid:
                        ingest_identity_relation(
                            {"from": oid, "to": usid, "relationship": "HasSession", "provider": "ad", "evidence": ["bloodhound-session"]},
                            default_provider="ad",
                        )
                for adm in entry.get("Admins") or []:
                    if not isinstance(adm, dict):
                        continue
                    asid = str(adm.get("ObjectIdentifier") or adm.get("MemberId") or "").strip()
                    if asid:
                        ingest_identity_relation(
                            {"from": asid, "to": oid, "relationship": "AdminTo", "provider": "ad", "evidence": ["bloodhound-admin"]},
                            default_provider="ad",
                        )

    nodes = list(nodes_by_id.values())
    choke_points = _compute_metrics_and_choke_points(nodes, edges)
    identity_choke_points = [cp for cp in choke_points if cp.get("is_identity_choke_point")]

    by_type = {ntype: 0 for ntype in NODE_TYPES}
    by_severity: dict[str, int] = {}
    identity_by_provider: dict[str, int] = {}
    escalation_by_provider: dict[str, int] = {}
    kev_listed = 0
    escalation_edge_count = 0

    for node in nodes:
        t = node.get("type", "other")
        by_type[t] = by_type.get(t, 0) + 1
        if t == "finding":
            sev = str(node.get("severity") or "not_determined")
            by_severity[sev] = by_severity.get(sev, 0) + 1
            if node.get("kev_status") == "listed":
                kev_listed += 1
        elif t == "identity":
            prov = str(node.get("provider") or "generic")
            identity_by_provider[prov] = identity_by_provider.get(prov, 0) + 1

    for edge in edges:
        if edge.get("is_escalation"):
            escalation_edge_count += 1
            prov = str(edge.get("provider") or "generic")
            escalation_by_provider[prov] = escalation_by_provider.get(prov, 0) + 1

    graph_data: dict[str, Any] = {
        "schema_version": "1.1",
        "mode": "conservative-offline",
        "nodes": nodes,
        "edges": edges,
        "choke_points": choke_points,
        "identity_choke_points": identity_choke_points,
        "summary": {
            "total_nodes": len(nodes),
            "total_edges": len(edges),
            "nodes_by_type": by_type,
            "findings_by_severity": by_severity,
            "kev_listed_findings": kev_listed,
            "choke_point_count": len(choke_points),
            "identity_choke_point_count": len(identity_choke_points),
            "identity_nodes_by_provider": identity_by_provider,
            "escalation_edge_count": escalation_edge_count,
            "escalation_edges_by_provider": escalation_by_provider,
        },
        "limitations": [
            "Las relaciones representan asociaciones de evidencia; no demuestran una ruta explotable ni atribución.",
            "Los choke points son métricas topológicas (articulación, intermediación, grado y aristas de escalación) para priorizar revisión humana.",
            "Las rutas de identidad (AD/BloodHound, AWS, Azure/Entra, GCP) se basan en relaciones ingeridas offline y deben verificarse en el entorno real.",
        ],
    }
    crit_paths = shortest_critical_paths(graph_data)
    graph_data["critical_paths"] = crit_paths
    graph_data["summary"]["critical_path_count"] = len(crit_paths)
    return graph_data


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
        elif ntype == "identity":
            suffix = " (id-choke)" if node.get("is_identity_choke_point") else ""
            lines.append(f'  {nid}[/"{label}{suffix}"/]')
        elif node.get("is_choke_point"):
            lines.append(f'  {nid}[["{label} (choke)"]]')
        else:
            lines.append(f'  {nid}["{label}"]')
    for edge in graph.get("edges", []):
        src = _safe_id(str(edge["from"]))
        dst = _safe_id(str(edge["to"]))
        rel = str(edge.get("relationship", "rel")).replace("|", "/")
        if edge.get("is_escalation"):
            lines.append(f"  {src} ==>|{rel}| {dst}")
        else:
            lines.append(f"  {src} -->|{rel}| {dst}")
    return "\n".join(lines) + "\n"


def html_report(graph: dict[str, Any], path: pathlib.Path, lang: str = "es") -> None:
    """Genera un grafo interactivo SVG completamente offline (cero CDN) con soporte es/en."""
    is_en = str(lang or "es").strip().lower().startswith("en")
    html_lang = "en" if is_en else "es"
    payload = json.dumps(graph, ensure_ascii=False).replace("</", "<\\/")
    summary = graph.get("summary") or {}
    total_nodes = int(summary.get("total_nodes", len(graph.get("nodes", []))))
    total_edges = int(summary.get("total_edges", len(graph.get("edges", []))))
    choke_count = int(summary.get("choke_point_count", len(graph.get("choke_points", []))))
    id_choke_count = int(summary.get("identity_choke_point_count", len(graph.get("identity_choke_points", []))))
    esc_count = int(summary.get("escalation_edge_count", 0))
    kev_count = int(summary.get("kev_listed_findings", 0))
    crit_path_count = int(summary.get("critical_path_count", len(graph.get("critical_paths", []))))
    title = html.escape("Attack Path Graph — Loto Offline")
    lbl_subtitle = (
        "Conservative mode: edges represent evidence associations and require human review."
        if is_en
        else "Modo conservador: las relaciones representan asociaciones de evidencia y requieren revisión humana."
    )
    lbl_nodes = "Nodes" if is_en else "Nodos"
    lbl_edges = "Edges" if is_en else "Relaciones"
    lbl_esc = "Escalation" if is_en else "Escalación"
    lbl_kev = "KEV listed" if is_en else "KEV listados"
    lbl_cpaths = "Critical paths" if is_en else "Rutas críticas"
    lbl_search = "Search ID, identity, CVE, CWE, ATT&amp;CK…" if is_en else "Buscar ID, identidad, CVE, CWE, ATT&amp;CK…"
    lbl_sev = "Severity:" if is_en else "Severidad:"
    lbl_layers = "Layers:" if is_en else "Capas:"
    lbl_identity = "Identity" if is_en else "Identidad"
    lbl_asset = "Asset" if is_en else "Activo"
    lbl_finding = "Finding" if is_en else "Hallazgo"
    lbl_kev_only = "KEV only" if is_en else "Solo KEV"
    lbl_choke_only = "Choke points only" if is_en else "Solo choke points"

    page = f"""<!doctype html>
<html lang="{html_lang}">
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
    --esc: #f59e0b;
    --kev: #ef4444;
    --sev-critical: #dc2626;
    --sev-high: #ea580c;
    --sev-medium: #eab308;
    --sev-low: #22c55e;
    --sev-info: #38bdf8;
    --sev-nd: #64748b;
    --type-identity: #14b8a6;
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
    <p>{html.escape(lbl_subtitle)}</p>
  </div>
  <div class="stats">
    <span class="stat">{html.escape(lbl_nodes)}: <strong id="s-nodes">{total_nodes}</strong></span>
    <span class="stat">{html.escape(lbl_edges)}: <strong id="s-edges">{total_edges}</strong></span>
    <span class="stat choke">Choke points: <strong id="s-chokes">{choke_count}</strong></span>
    <span class="stat choke">Identity chokes: <strong id="s-id-chokes">{id_choke_count}</strong></span>
    <span class="stat">{html.escape(lbl_esc)}: <strong id="s-esc">{esc_count}</strong></span>
    <span class="stat kev">{html.escape(lbl_kev)}: <strong id="s-kev">{kev_count}</strong></span>
    <span class="stat">{html.escape(lbl_cpaths)}: <strong id="s-cpaths">{crit_path_count}</strong></span>
  </div>
</header>
<div class="toolbar">
  <input id="search" type="search" placeholder="{lbl_search}">
  <div class="group" id="sev-filters">
    <span>{html.escape(lbl_sev)}</span>
    <label><input type="checkbox" value="critical" checked> critical</label>
    <label><input type="checkbox" value="high" checked> high</label>
    <label><input type="checkbox" value="medium" checked> medium</label>
    <label><input type="checkbox" value="low" checked> low</label>
    <label><input type="checkbox" value="info" checked> info</label>
    <label><input type="checkbox" value="not_determined" checked> n/d</label>
  </div>
  <div class="group" id="type-filters">
    <span>{html.escape(lbl_layers)}</span>
    <label><input type="checkbox" value="identity" checked> {html.escape(lbl_identity)}</label>
    <label><input type="checkbox" value="asset" checked> {html.escape(lbl_asset)}</label>
    <label><input type="checkbox" value="finding" checked> {html.escape(lbl_finding)}</label>
    <label><input type="checkbox" value="cwe" checked> CWE</label>
    <label><input type="checkbox" value="capec" checked> CAPEC</label>
    <label><input type="checkbox" value="attack" checked> ATT&amp;CK</label>
  </div>
  <div class="group">
    <label><input type="checkbox" id="kev-only"> {html.escape(lbl_kev_only)}</label>
    <label><input type="checkbox" id="choke-only"> {html.escape(lbl_choke_only)}</label>
    <label><input type="checkbox" id="identity-only"> Solo identidad / escalación</label>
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
    <svg id="graph" viewBox="0 0 1480 620" xmlns="http://www.w3.org/2000/svg">
      <defs>
        <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b"/>
        </marker>
        <marker id="arrow-esc" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#f59e0b"/>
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
  <span><i class="dot" style="background:var(--type-identity)"></i>Identidad (AD/AWS/Azure/GCP)</span>
  <span><i class="dot" style="background:var(--type-asset)"></i>Activo</span>
  <span><i class="dot" style="background:var(--sev-critical)"></i>Critical</span>
  <span><i class="dot" style="background:var(--sev-high)"></i>High</span>
  <span><i class="dot" style="background:var(--sev-medium)"></i>Medium</span>
  <span><i class="dot" style="background:var(--sev-low)"></i>Low</span>
  <span><i class="dot" style="background:var(--type-cwe)"></i>CWE</span>
  <span><i class="dot" style="background:var(--type-capec)"></i>CAPEC</span>
  <span><i class="dot" style="background:var(--type-attack)"></i>MITRE ATT&amp;CK</span>
  <span><i class="dot" style="background:var(--esc)"></i>Escalación</span>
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
  {{ type: "identity", title: "Identidades", x: 110 }},
  {{ type: "asset", title: "Activos", x: 350 }},
  {{ type: "finding", title: "Hallazgos", x: 600 }},
  {{ type: "cwe", title: "CWE", x: 850 }},
  {{ type: "capec", title: "CAPEC", x: 1090 }},
  {{ type: "attack", title: "MITRE ATT&CK", x: 1330 }},
];
const SEV_COLORS = {{
  critical: "#dc2626", high: "#ea580c", medium: "#eab308",
  low: "#22c55e", info: "#38bdf8", not_determined: "#64748b"
}};
const TYPE_COLORS = {{
  identity: "#14b8a6", asset: "#0ea5e9", finding: "#64748b",
  cwe: "#a855f7", capec: "#ec4899", attack: "#f43f5e"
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
svg.setAttribute("viewBox", `0 0 1480 ${{svgH}}`);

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
  const isEsc = Boolean(e.is_escalation);
  const x1 = p1.x + (p2.x >= p1.x ? W / 2 : -W / 2);
  const x2 = p2.x + (p2.x >= p1.x ? -W / 2 : W / 2);
  const cx = Math.abs(p1.x - p2.x) < 10 ? p1.x + W / 2 + 56 : (x1 + x2) / 2;
  const d = `M ${{x1}} ${{p1.y}} C ${{cx}} ${{p1.y}}, ${{cx}} ${{p2.y}}, ${{x2}} ${{p2.y}}`;
  const attrs = {{
    d,
    class: isEsc ? "edge esc" : "edge",
    "marker-end": isEsc ? "url(#arrow-esc)" : "url(#arrow)"
  }};
  if (isEsc) {{
    attrs.stroke = "#f59e0b";
    attrs["stroke-width"] = "2";
  }}
  const path = el("path", attrs, layerEdges);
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
  if (n.is_identity_choke_point) badges.push('<span class="badge badge-choke">Identity choke point</span>');
  else if (n.is_choke_point) badges.push('<span class="badge badge-choke">Choke point</span>');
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
  if (n.provider) fields.push(["Proveedor IAM", String(n.provider).toUpperCase()]);
  if (n.identity_kind) fields.push(["Clase identidad", n.identity_kind]);
  if (n.privileged != null) fields.push(["Privilegiada", n.privileged ? "Sí" : "No"]);
  if (n.escalation_edges) fields.push(["Aristas escalación", n.escalation_edges]);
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
        const tag = e.is_escalation ? " [ESC]" : "";
        return `<li data-id="${{esc(other)}}">${{dir}} <strong>${{esc(e.relationship)}}${{tag}}</strong>: ${{esc(other)}}</li>`;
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
  const identityOnly = document.getElementById("identity-only").checked;

  const visible = new Set();
  for (const n of nodes) {{
    if (!allowedTypes.has(n.type)) continue;
    if (n.type === "finding" && !allowedSevs.has(n.severity || "not_determined")) continue;
    if (kevOnly && n.kev_status !== "listed") continue;
    if (chokeOnly && !n.is_choke_point) continue;
    if (identityOnly && n.type !== "identity" && !(n.escalation_edges > 0)) continue;
    if (query) {{
      const hay = [n.id, n.label, n.type, n.provider, n.identity_kind, n.tactic, (n.cves || []).join(" ")].join(" ").toLowerCase();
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
    item.el.setAttribute("marker-end", item.edge.is_escalation ? "url(#arrow-esc)" : "url(#arrow)");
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

// --- What-if simulation & JSON/GraphML export ---
(function initWhatIfPanel() {{
  const disabledSet = new Set();
  const bar = document.createElement("div");
  bar.className = "toolbar";
  bar.id = "loto-whatif-bar";
  bar.style.cssText = "border-top:1px solid #334155;padding:8px 12px;gap:10px;display:flex;flex-wrap:wrap;align-items:center;";
  const info = document.createElement("span");
  info.id = "whatif-metrics";
  info.style.cssText = "font-size:12px;font-weight:600;";
  const resetBtn = document.createElement("button");
  resetBtn.type = "button";
  resetBtn.textContent = "Reset What-If";
  const btnJson = document.createElement("button");
  btnJson.type = "button";
  btnJson.textContent = "Export JSON";
  const btnGraphML = document.createElement("button");
  btnGraphML.type = "button";
  btnGraphML.textContent = "Export GraphML";
  bar.appendChild(info);
  bar.appendChild(resetBtn);
  bar.appendChild(btnJson);
  bar.appendChild(btnGraphML);
  const toolbarHost = document.querySelector(".toolbar");
  if (toolbarHost && toolbarHost.parentNode) {{
    toolbarHost.parentNode.insertBefore(bar, toolbarHost.nextSibling);
  }} else {{
    document.body.insertBefore(bar, document.body.firstChild);
  }}

  function edgeEnd(e) {{
    return [String(e.source || e.from || ""), String(e.target || e.to || "")];
  }}
  function countReachable(nodesList, edgesList) {{
    const ids = new Set(nodesList.map(n => String(n.id || "")));
    const adj = new Map();
    ids.forEach(id => adj.set(id, []));
    edgesList.forEach(e => {{
      const [s, t] = edgeEnd(e);
      if (adj.has(s) && ids.has(t)) adj.get(s).push(t);
    }});
    let total = 0;
    ids.forEach(start => {{
      const seen = new Set([start]);
      const stack = [start];
      while (stack.length) {{
        const cur = stack.pop();
        (adj.get(cur) || []).forEach(nxt => {{
          if (!seen.has(nxt)) {{ seen.add(nxt); stack.push(nxt); }}
        }});
      }}
      total += seen.size - 1;
    }});
    return total;
  }}
  const allNodes = (typeof GRAPH !== "undefined" && Array.isArray(GRAPH.nodes)) ? GRAPH.nodes : [];
  const allEdges = (typeof GRAPH !== "undefined" && Array.isArray(GRAPH.edges)) ? GRAPH.edges : [];
  const basePaths = countReachable(allNodes, allEdges);

  function refreshWhatIf() {{
    const remNodes = allNodes.filter(n => !disabledSet.has(String(n.id || "")));
    const remEdges = allEdges.filter(e => {{
      const [s, t] = edgeEnd(e);
      return !disabledSet.has(s) && !disabledSet.has(t);
    }});
    const afterPaths = countReachable(remNodes, remEdges);
    const broken = Math.max(0, basePaths - afterPaths);
    const pct = basePaths > 0 ? Math.round((broken / basePaths) * 1000) / 10 : 0;
    info.textContent = `What-If: ${{disabledSet.size}} node(s) disabled · ${{broken}}/${{basePaths}} paths broken (${{pct}}%)`;
    document.querySelectorAll(".node").forEach(el => {{
      const nid = el.getAttribute("data-id") || el.getAttribute("id") || "";
      el.style.opacity = disabledSet.has(nid) ? "0.22" : "1";
    }});
  }}
  document.querySelectorAll(".node").forEach(el => {{
    el.addEventListener("dblclick", (ev) => {{
      ev.stopPropagation();
      const nid = el.getAttribute("data-id") || el.getAttribute("id") || "";
      if (!nid) return;
      if (disabledSet.has(nid)) disabledSet.delete(nid); else disabledSet.add(nid);
      refreshWhatIf();
    }});
  }});
  resetBtn.addEventListener("click", () => {{ disabledSet.clear(); refreshWhatIf(); }});
  function downloadText(content, filename, mime) {{
    const blob = new Blob([content], {{ type: mime }});
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 500);
  }}
  btnJson.addEventListener("click", () => {{
    downloadText(JSON.stringify({{ nodes: allNodes, edges: allEdges, disabled: Array.from(disabledSet) }}, null, 2), "loto-graph.json", "application/json");
  }});
  btnGraphML.addEventListener("click", () => {{
    const esc = (s) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
    const ns = '<?xml version="1.0" encoding="UTF-8"?><graphml xmlns="http://graphml.graphdrawing.org/xmlns">';
    const keys = '<key id="d_label" for="node" attr.name="label" attr.type="string"/><key id="d_type" for="node" attr.name="type" attr.type="string"/><key id="d_rel" for="edge" attr.name="relationship" attr.type="string"/>';
    const nsHtml = allNodes.map(n => `<node id="${{esc(n.id)}}"><data key="d_label">${{esc(n.label || n.id)}}</data><data key="d_type">${{esc(n.type || n.kind || "entity")}}</data></node>`).join("");
    const esHtml = allEdges.map((e, i) => {{ const [s, t] = edgeEnd(e); return `<edge id="e${{i}}" source="${{esc(s)}}" target="${{esc(t)}}"><data key="d_rel">${{esc(e.relationship || e.label || "linked_to")}}</data></edge>`; }}).join("");
    downloadText(ns + keys + '<graph id="loto" edgedefault="directed">' + nsHtml + esHtml + "</graph></graphml>", "loto-graph.graphml", "application/xml");
  }});
  refreshWhatIf();
}})();
</script>
</body>
</html>
"""
    path.write_text(page, encoding="utf-8")


def write_graph(doc: dict[str, Any], output: pathlib.Path, lang: str = "es") -> dict[str, Any]:
    from .graph_export import export_graph_graphml, export_graph_json

    output.mkdir(parents=True, exist_ok=True)
    graph = build_graph(doc)
    (output / "graph.json").write_text(json.dumps(graph, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (output / "graph.cytoscape.json").write_text(export_graph_json(graph, fmt="cytoscape") + "\n", encoding="utf-8")
    (output / "graph.graphml").write_text(export_graph_graphml(graph) + "\n", encoding="utf-8")
    (output / "graph.mmd").write_text(mermaid(graph), encoding="utf-8")
    html_report(graph, output / "graph.html", lang=lang)
    return {
        "status": "generated",
        "output": str(output),
        "nodes": len(graph["nodes"]),
        "edges": len(graph["edges"]),
        "choke_points": len(graph["choke_points"]),
        "identity_choke_points": len(graph.get("identity_choke_points", [])),
        "critical_paths": len(graph.get("critical_paths", [])),
        "formats": ["json", "cytoscape-json", "graphml", "mermaid", "html-whatif"],
        "lang": "en" if lang == "en" else "es",
        "network_used": False,
    }
