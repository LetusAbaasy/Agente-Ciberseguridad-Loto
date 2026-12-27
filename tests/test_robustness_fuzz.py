"""Pruebas de robustez: fuzz ligero, ZIP bombs, ciclos en grafos, encoding e inyección HTML/SVG/CSV."""
from __future__ import annotations

import csv
import io
import json
import pathlib
import random
import zipfile

import pytest

from loto.bloodhound_ingest import load_bloodhound_bundle
from loto.diff import compare_assessments, write_diff_html
from loto.graph import build_graph, html_report, shortest_critical_paths
from loto.modern_parsers import (
    parse_grype_json,
    parse_prowler_json,
    parse_semgrep_json,
)
from loto.ticket_exporters import export_jira_csv
from loto.vex import apply_vex_statements, parse_openvex


def test_bloodhound_zip_bomb_and_path_traversal_blocked(tmp_path: pathlib.Path) -> None:
    traversal_zip = tmp_path / "traversal.zip"
    with zipfile.ZipFile(traversal_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("../evil.json", json.dumps({"data": []}))
    with pytest.raises(ValueError, match="Ruta no segura"):
        load_bloodhound_bundle(traversal_zip)

    bomb_zip = tmp_path / "bomb.zip"
    big_payload = json.dumps({"data": [{"x": "A" * 500000}]})
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("users.json", big_payload)
    with pytest.raises(ValueError, match="ZIP bomb|Ratio de compresión"):
        load_bloodhound_bundle(bomb_zip)


def test_graph_dijkstra_handles_cycles_without_looping() -> None:
    graph = {
        "nodes": [
            {"id": "a", "type": "identity", "label": "Entry", "exposure": "internet"},
            {"id": "b", "type": "identity", "label": "Mid"},
            {"id": "c", "type": "identity", "label": "Admin", "criticality": "critical", "is_identity_choke_point": True},
        ],
        "edges": [
            {"from": "a", "to": "b", "relationship": "MemberOf", "is_escalation": False},
            {"from": "b", "to": "a", "relationship": "GenericAll", "is_escalation": True},
            {"from": "b", "to": "c", "relationship": "WriteDacl", "is_escalation": True},
            {"from": "c", "to": "a", "relationship": "MemberOf", "is_escalation": False},
        ],
    }
    paths = shortest_critical_paths(graph, sources=["a"], targets=["c"])
    assert len(paths) == 1
    assert paths[0]["nodes"] == ["a", "b", "c"]
    assert paths[0]["hops"] == 2
    assert paths[0]["weight"] > 0


def test_html_svg_and_csv_injection_escaped(tmp_path: pathlib.Path) -> None:
    xss_payload = '<script>alert(1)</script><svg onload=alert(2)>'
    formula_payload = '=CMD|" /C calc"!A0'

    doc = {
        "schema_version": "1.1",
        "assessment_id": "LOTO-INJ",
        "title": xss_payload,
        "findings": [
            {
                "finding_id": "F-1",
                "title": formula_payload,
                "severity": "high",
                "owner": "+admin",
                "asset": {"asset_id": xss_payload, "hostname": xss_payload},
                "description": xss_payload,
                "recommendation": "@malicious()",
                "evidence": [{"raw": xss_payload}],
            }
        ],
    }

    # Diff HTML escaping
    diff_res = compare_assessments({"assessment_id": "PREV", "findings": []}, doc)
    diff_out = tmp_path / "diff.html"
    write_diff_html(diff_res, diff_out)
    diff_html = diff_out.read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in diff_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in diff_html

    # Graph HTML escaping (no raw closing </script> breakout)
    g = build_graph(doc)
    g_out = tmp_path / "graph.html"
    html_report(g, g_out, lang="en")
    g_html = g_out.read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in g_html
    assert 'lang="en"' in g_html

    # Jira CSV formula neutralization
    csv_out = tmp_path / "jira.csv"
    export_jira_csv(doc, csv_out, lang="es")
    rows = list(csv.reader(io.StringIO(csv_out.read_text(encoding="utf-8"))))
    assert len(rows) == 2
    summary_cell = rows[1][0]
    owner_cell = rows[1][3]
    assert not summary_cell.startswith(("=", "+", "-", "@"))
    assert owner_cell.startswith("'")


def test_encoding_utf8_bom_and_lightweight_fuzz() -> None:
    rng = random.Random(42)
    weird_strings = [
        "café-ñ-ü",
        "日本語テスト",
        "zero\u200bwidth",
        "quote\"and'apostrophe",
        "slash\\backslash",
    ]
    for _ in range(25):
        s = rng.choice(weird_strings)
        prowler = [{"CheckID": f"C-{rng.randint(1, 999)}", "CheckTitle": s, "Status": "FAIL", "Severity": "HIGH"}]
        assert len(parse_prowler_json(prowler)) == 1
        grype = {"matches": [{"vulnerability": {"id": "CVE-2026-0001", "severity": "High", "description": s}, "artifact": {"name": s, "version": "1.0"}}]}
        assert len(parse_grype_json(grype)) == 1
        semgrep = {"results": [{"check_id": "rule.test", "path": "a/b.py", "start": {"line": 1}, "extra": {"message": s, "severity": "WARNING"}}]}
        assert len(parse_semgrep_json(semgrep)) == 1

    # OpenVEX malformed fuzz inputs raise ValueError cleanly
    for bad in ({}, {"statements": "not-a-list"}, {"statements": [{"status": "not_affected", "vulnerability": {"name": "CVE-2026-1"}}]}):
        with pytest.raises(ValueError):
            parse_openvex(bad)

    # Apply VEX with empty/non-dict finding entries does not crash
    updated, summary = apply_vex_statements({"findings": ["bad", None, {"finding_id": "F1", "cve_ids": ["CVE-2026-1"]}]}, [])
    assert summary["total_statements"] == 0
    assert len(updated["findings"]) == 3
