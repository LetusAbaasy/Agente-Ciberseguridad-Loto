"""Pruebas de cobertura para las funciones de hoja de ruta integradas."""
from __future__ import annotations

import datetime
import json
import pathlib
import zipfile

from loto.cli import main as cli_main
from loto.diff import compare_assessments, compute_mttr, detect_regressions, project_sla_breaches
from loto.graph import build_graph, shortest_critical_paths, write_graph
from loto.ssvc import apply_ssvc_policy, load_policy


def test_diff_mttr_regressions_and_sla_projections() -> None:
    t0 = {
        "schema_version": "1.1",
        "assessment_id": "T0",
        "created_at": "2026-12-01T00:00:00Z",
        "findings": [
            {"finding_id": "F-1", "title": "SQLi", "severity": "critical", "owner": "appsec", "created_at": "2026-12-01T00:00:00Z"},
            {"finding_id": "F-2", "title": "XSS", "severity": "high", "owner": "web", "created_at": "2026-12-01T00:00:00Z"},
        ],
    }
    t1 = {
        "schema_version": "1.1",
        "assessment_id": "T1",
        "created_at": "2026-12-05T00:00:00Z",
        "findings": [
            {"finding_id": "F-1", "title": "SQLi", "severity": "critical", "owner": "appsec", "status": "fixed"},
            {"finding_id": "F-2", "title": "XSS", "severity": "high", "owner": "web", "status": "open"},
        ],
    }
    t2 = {
        "schema_version": "1.1",
        "assessment_id": "T2",
        "created_at": "2026-12-10T00:00:00Z",
        "findings": [
            {"finding_id": "F-1", "title": "SQLi", "severity": "critical", "owner": "appsec", "status": "open", "sla_due_date": "2026-12-08"},
            {"finding_id": "F-2", "title": "XSS", "severity": "high", "owner": "web", "status": "open", "sla_due_date": "2026-12-20"},
            {"finding_id": "F-3", "title": "Misconfig", "severity": "medium", "owner": "cloud", "status": "open", "sla_due_date": "2027-01-05"},
        ],
    }

    mttr = compute_mttr(t0, t1)
    assert mttr["resolved_count"] == 1
    assert mttr["overall_days"] == 4.0
    assert "appsec" in mttr["by_owner"]
    assert "critical" in mttr["by_severity"]

    regs = detect_regressions(t0, t2, history=[t0, t1, t2])
    assert len(regs) == 1
    assert regs[0]["finding_id"] == "F-1"

    sla = project_sla_breaches(t2, as_of=datetime.date(2026, 12, 10))
    assert sla["overdue_now_count"] == 1
    assert sla["horizons"]["7_days"]["projected_due_or_overdue_count"] == 1
    assert sla["horizons"]["14_days"]["projected_due_or_overdue_count"] == 2
    assert sla["horizons"]["30_days"]["projected_due_or_overdue_count"] == 3

    comp = compare_assessments(t0, t2, history=[t0, t1, t2], as_of=datetime.date(2026, 12, 10))
    assert comp["counts"]["regressions"] == 1
    assert "mttr" in comp
    assert "sla_projection" in comp


def test_ssvc_respects_vex_suppression_auditably() -> None:
    policy = load_policy()
    doc = {
        "schema_version": "1.1",
        "assessment_id": "LOTO-VEX-SSVC",
        "findings": [
            {
                "finding_id": "F-SUP",
                "severity": "critical",
                "vulnerability_metadata": {"kev": {"status": "listed"}, "cvss": {"status": "scored", "base_score": 9.8}},
                "vex": {"status": "not_affected", "justification": "vulnerable_code_not_present", "suppressed": True},
                "vex_suppressed": True,
            },
            {
                "finding_id": "F-ACT",
                "severity": "critical",
                "vulnerability_metadata": {"kev": {"status": "listed"}, "cvss": {"status": "scored", "base_score": 9.8}},
            },
        ],
    }
    summary = apply_ssvc_policy(doc, policy, overwrite=True)
    assert summary["suppressed_by_vex"] == 1
    sup_f = doc["findings"][0]
    act_f = doc["findings"][1]
    assert sup_f["reporting"]["ssvc"]["decision"] == "Track"
    assert sup_f["reporting"]["governance"]["sla"]["status"] == "not_applicable"
    assert "vex-not_affected" in sup_f["reporting"]["ssvc"]["rationale"]
    assert act_f["reporting"]["ssvc"]["decision"] in ("Act", "Attend")


def test_graph_critical_paths_and_bilingual_output(tmp_path: pathlib.Path) -> None:
    doc = {
        "schema_version": "1.1",
        "assessment_id": "LOTO-GRAPH",
        "asset_context": [
            {"asset_id": "web-01", "hostname": "web.example", "exposure": "internet", "criticality": "medium"},
            {"asset_id": "db-01", "hostname": "db.internal", "exposure": "internal", "criticality": "critical"},
        ],
        "findings": [
            {
                "finding_id": "F-1",
                "title": "RCE",
                "severity": "critical",
                "asset_refs": ["web-01"],
                "vulnerability_metadata": {"kev": {"status": "listed"}, "attack_mapping": [{"id": "T1190", "name": "Exploit Public-Facing App"}]},
            }
        ],
    }
    g = build_graph(doc)
    assert "critical_paths" in g
    assert "critical_path_count" in g["summary"]
    assert isinstance(shortest_critical_paths(g), list)

    res_en = write_graph(doc, tmp_path / "g_en", lang="en")
    assert res_en["lang"] == "en"
    assert "Critical paths" in (tmp_path / "g_en" / "graph.html").read_text(encoding="utf-8")

    res_es = write_graph(doc, tmp_path / "g_es", lang="es")
    assert res_es["lang"] == "es"
    assert "Rutas críticas" in (tmp_path / "g_es" / "graph.html").read_text(encoding="utf-8")


def test_cli_integrations_doctor_verify_vex_tickets_bloodhound_modern(tmp_path: pathlib.Path, capsys) -> None:
    # doctor
    rc = cli_main(["--lang", "en", "doctor", "--root", str(tmp_path)])
    assert rc == 0
    doctor_out = json.loads(capsys.readouterr().out)
    assert doctor_out["status"] in ("ready", "degraded")
    assert "mcp_server" in doctor_out

    # verify-bundle
    sample_file = tmp_path / "hello.txt"
    sample_file.write_text("hola", encoding="utf-8")
    import hashlib
    digest = hashlib.sha256(b"hola").hexdigest()
    manifest = tmp_path / "MANIFEST.sha256.json"
    manifest.write_text(json.dumps({"files": {"hello.txt": digest}}), encoding="utf-8")
    rc = cli_main(["verify-bundle", str(manifest), "--root", str(tmp_path)])
    assert rc == 0
    vb_out = json.loads(capsys.readouterr().out)
    assert vb_out["status"] == "passed"

    # vex apply + export + status
    assess_path = tmp_path / "assessment.json"
    assess_doc = {
        "schema_version": "1.1",
        "assessment_id": "LOTO-CLI",
        "title": "CLI Test",
        "created_at": "2026-12-01T00:00:00Z",
        "findings": [
            {"finding_id": "F-1", "title": "Bug", "severity": "high", "cve_ids": ["CVE-2026-9999"], "asset": {"asset_id": "srv-1"}}
        ],
    }
    assess_path.write_text(json.dumps(assess_doc), encoding="utf-8")
    vex_in = tmp_path / "in.openvex.json"
    vex_in.write_text(json.dumps({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "statements": [{
            "vulnerability": {"name": "CVE-2026-9999"},
            "status": "not_affected",
            "justification": "component_not_present",
            "products": [{"@id": "srv-1"}],
        }],
    }), encoding="utf-8")
    vex_applied = tmp_path / "applied.json"
    assert cli_main(["vex", "apply", str(assess_path), "--vex", str(vex_in), "--output", str(vex_applied)]) == 0
    capsys.readouterr()
    assert cli_main(["vex", "status", str(vex_applied)]) == 0
    status_out = json.loads(capsys.readouterr().out)
    assert status_out["suppressed_count"] == 1
    assert cli_main(["vex", "export", str(vex_applied), "--output", str(tmp_path / "out.csaf.json"), "--format", "csaf"]) == 0
    capsys.readouterr()

    # export ticket formats + --audience
    assert cli_main(["export", str(assess_path), "--format", "jira-csv", "--output", str(tmp_path / "jira.csv")]) == 0
    assert cli_main(["export", str(assess_path), "--format", "github-issues", "--output", str(tmp_path / "gh.md")]) == 0
    assert cli_main(["export", str(assess_path), "--format", "servicenow", "--output", str(tmp_path / "snow.json")]) == 0
    assert cli_main(["export", str(assess_path), "--format", "markdown", "--audience", "executive", "--output", str(tmp_path / "exec.md")]) == 0
    assert "KPI" in (tmp_path / "exec.md").read_text(encoding="utf-8")
    capsys.readouterr()

    # bloodhound bundle
    bh_zip = tmp_path / "bh.zip"
    with zipfile.ZipFile(bh_zip, "w") as zf:
        zf.writestr("users.json", json.dumps({"meta": {"type": "users", "version": 6}, "data": [{"ObjectIdentifier": "S-1-5-21-1"}]}))
    assert cli_main(["bloodhound", str(bh_zip), "--output", str(tmp_path / "bh_out.json")]) == 0
    capsys.readouterr()

    # modern-import
    semgrep_path = tmp_path / "semgrep.json"
    semgrep_path.write_text(json.dumps({
        "results": [{"check_id": "py.sec.eval", "path": "app.py", "start": {"line": 10}, "extra": {"message": "Avoid eval", "severity": "ERROR"}}]
    }), encoding="utf-8")
    assert cli_main(["modern-import", str(semgrep_path), "--output", str(tmp_path / "modern_out.json")]) == 0
    modern_doc = json.loads((tmp_path / "modern_out.json").read_text(encoding="utf-8"))
    assert len(modern_doc["findings"]) == 1
