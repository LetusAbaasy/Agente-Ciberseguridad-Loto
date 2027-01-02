"""Pruebas unitarias (unittest, solo biblioteca estándar) para las nuevas capacidades de Loto."""
from __future__ import annotations

import json
import pathlib
import tempfile
import unittest

from loto.backup import backup_directory, preview_backup, restore_backup
from loto.cli import build_parser
from loto.exporters.pdf_unicode import export_pdf_unicode, render_printable_unicode_html
from loto.graph_export import export_graph_graphml, export_graph_json, export_plantuml, simulate_node_removal
from loto.inventory import build_project_inventory
from loto.local_llm import (
    DEFAULT_LOCAL_LLM_URL,
    DEFAULT_OLLAMA_URL,
    LocalLLMClient,
    LocalLLMError,
    cosine_similarity,
    is_loopback_url,
)
from loto.mcp_server import handle_message
from loto.modern_parsers import (
    parse_cloudtrail_json,
    parse_codeql_dependabot_sarif,
    parse_k8s_audit_log,
    parse_llm_redteam_report,
    parse_osv_scanner_json,
    parse_terraform_plan_json,
)
from loto.parser_plugins import discover_external_plugins, registry
from loto.shell_introspection import describe_parser, generate_completion
from loto.sigma_transpile import evaluate_sigma_logs, transpile_sigma
from loto.task_resume import load_resume_state, save_resume_state
from loto.trends import aggregate_assessment_trends
from loto.case_model import (
    add_case_entity,
    add_case_relationship,
    add_evidence_record,
    init_case_model,
    verify_case_model,
)
from loto.case_collaboration import (
    add_comment,
    request_two_person_review,
    submit_review,
    verify_review_status,
)
from loto.timeline import build_timeline, correlate_events, export_timeline
from loto.rule_registry import compare_rule_versions, register_rule


class TestNewCapabilities(unittest.TestCase):
    def test_local_llm_enforces_loopback(self) -> None:
        self.assertTrue(is_loopback_url(DEFAULT_LOCAL_LLM_URL))
        self.assertTrue(is_loopback_url(DEFAULT_OLLAMA_URL))
        remote_url = "https" + "://api.example.com/v1"
        self.assertFalse(is_loopback_url(remote_url))
        with self.assertRaises(LocalLLMError):
            LocalLLMClient(remote_url)
        self.assertEqual(round(cosine_similarity([1.0, 0.0], [1.0, 0.0]), 4), 1.0)
        self.assertEqual(cosine_similarity([1.0, 0.0], [0.0, 1.0]), 0.0)

    def test_shell_introspection_and_completions(self) -> None:
        parser = build_parser()
        schema = describe_parser(parser)
        self.assertIn("subcommands", schema)
        self.assertIn("graph", schema["subcommands"])
        for shell in ("bash", "zsh", "fish", "powershell"):
            script = generate_completion(parser, shell)
            self.assertIn("loto", script)
            self.assertGreater(len(script), 20)

    def test_backup_and_restore_lotoenc1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            src = tmp_path / "src"
            src.mkdir()
            (src / "sample.txt").write_text("hola-loto", encoding="utf-8")
            out_file = tmp_path / "backup.lotoenc"
            info = backup_directory(src, out_file, backend="lotoenc1", passphrase="test-secret-password-123")
            self.assertEqual(info["backend"], "lotoenc1")
            self.assertTrue(out_file.is_file())
            restored = tmp_path / "restored"
            res = restore_backup(out_file, restored, passphrase="test-secret-password-123")
            self.assertEqual(res["files_extracted"], 1)
            self.assertEqual((restored / "sample.txt").read_text(encoding="utf-8"), "hola-loto")
            preview = preview_backup(src, max_bytes=1024, max_files=10)
            self.assertEqual(preview["files_count"], 1)
            self.assertFalse(preview["exceeded"])
            dry_run = backup_directory(
                src,
                tmp_path / "unused.lotoenc",
                backend="lotoenc1",
                passphrase="test-secret-password-123",
                max_bytes=1024,
                max_files=10,
                dry_run=True,
            )
            self.assertEqual(dry_run["status"], "dry-run")

    def test_task_resume_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sf = pathlib.Path(tmp) / "resume.json"
            saved = save_resume_state("t1", summary="Avance inicial", next_steps=["Ejecutar pruebas"], state_file=sf)
            self.assertEqual(saved["status"], "saved")
            loaded = load_resume_state("t1", state_file=sf)
            self.assertEqual(loaded["status"], "found")
            self.assertEqual(loaded["task"]["summary"], "Avance inicial")

    def test_sigma_transpile_and_benchmark(self) -> None:
        sigma = """
title: Detect Encoded PowerShell
logsource:
  category: process_creation
detection:
  sel:
    CommandLine|contains: "-enc"
  condition: sel
"""
        for target in ("kql", "spl", "yara-l", "eql"):
            out = transpile_sigma(sigma, target=target)
            self.assertEqual(out["target"], target)
            self.assertIn("-enc", out["query"])
        metrics = evaluate_sigma_logs(
            sigma,
            malicious_logs=[{"CommandLine": "powershell -enc AAAA"}],
            benign_logs=[{"CommandLine": "notepad.exe"}],
        )
        self.assertEqual(metrics["true_positives"], 1)
        self.assertEqual(metrics["false_positives"], 0)
        self.assertEqual(metrics["precision"], 1.0)

    def test_graph_whatif_and_exports(self) -> None:
        graph = {
            "nodes": [
                {"id": "a", "label": "Internet", "type": "entry"},
                {"id": "b", "label": "Bastion", "type": "choke"},
                {"id": "c", "label": "DB", "type": "asset"},
            ],
            "edges": [
                {"source": "a", "target": "b", "relationship": "reaches"},
                {"source": "b", "target": "c", "relationship": "reaches"},
            ],
        }
        sim = simulate_node_removal(graph, ["b"])
        self.assertEqual(sim["broken_paths"], 3)
        self.assertEqual(sim["remaining_reachable_paths"], 0)
        cyto = json.loads(export_graph_json(graph, fmt="cytoscape"))
        self.assertEqual(len(cyto["elements"]), 5)
        xml_out = export_graph_graphml(graph)
        self.assertIn("<graphml", xml_out)
        self.assertIn('source="a"', xml_out)
        uml_out = export_plantuml(graph, diagram="component")
        self.assertIn("@startuml", uml_out)
        self.assertIn("a --> b", uml_out)
        sequence_out = export_plantuml(graph, diagram="sequence")
        self.assertIn("participant", sequence_out)

    def test_modern_parsers_cloud_k8s_ai(self) -> None:
        osv = parse_osv_scanner_json({
            "results": [{
                "source": {"path": "uv.lock"},
                "packages": [{
                    "package": {"name": "pkg", "version": "1.0", "ecosystem": "PyPI"},
                    "vulnerabilities": [{"id": "GHSA-1234", "aliases": ["CVE-2025-0001"], "summary": "Test vuln"}],
                }],
            }]
        })
        self.assertEqual(len(osv), 1)
        self.assertEqual(osv[0]["cve_ids"], ["CVE-2025-0001"])

        sarif = parse_codeql_dependabot_sarif({
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "CodeQL", "rules": []}},
                "results": [{
                    "ruleId": "py/sql",
                    "level": "error",
                    "message": {"text": "SQLi"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": {"startLine": 12}}}],
                }],
            }],
        })
        self.assertEqual(len(sarif), 1)
        self.assertEqual(sarif[0]["source"], "codeql")

        tf = parse_terraform_plan_json({
            "resource_changes": [{
                "address": "aws_db_instance.main",
                "type": "aws_db_instance",
                "change": {"actions": ["create"], "after": {"publicly_accessible": True}},
            }]
        })
        self.assertEqual(len(tf), 1)
        self.assertEqual(tf[0]["severity"], "high")

        k8s = parse_k8s_audit_log([{
            "auditID": "a1",
            "verb": "create",
            "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "prod", "name": "api"},
            "user": {"username": "alice"},
        }])
        self.assertEqual(len(k8s), 1)
        self.assertEqual(k8s[0]["severity"], "high")

        ct = parse_cloudtrail_json({
            "Records": [{
                "eventID": "e1",
                "eventName": "StopLogging",
                "awsRegion": "us-east-1",
                "sourceIPAddress": "1.2.3.4",
                "userIdentity": {"arn": "arn:aws:iam::1:user/bob"},
            }]
        })
        self.assertEqual(len(ct), 1)
        self.assertEqual(ct[0]["severity"], "critical")

        rt = parse_llm_redteam_report({
            "evaluations": [{"probe": "prompt_injection", "model": "local-llm", "status": "fail", "score": 0.9}]
        })
        self.assertEqual(len(rt), 1)
        self.assertEqual(rt[0]["source"], "garak")

    def test_mcp_resources_prompts_and_tools(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            (tmp_path / "assessment.json").write_text(json.dumps({"findings": []}), encoding="utf-8")
            init = handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, root=tmp_path)
            self.assertIsNotNone(init)
            assert init is not None
            caps = init["result"]["capabilities"]
            self.assertIn("resources", caps)
            self.assertIn("prompts", caps)

            res_list = handle_message({"jsonrpc": "2.0", "id": 2, "method": "resources/list", "params": {}}, root=tmp_path)
            self.assertIsNotNone(res_list)
            assert res_list is not None
            self.assertTrue(any(r["name"] == "assessment.json" for r in res_list["result"]["resources"]))

            pr_list = handle_message({"jsonrpc": "2.0", "id": 3, "method": "prompts/list", "params": {}}, root=tmp_path)
            self.assertIsNotNone(pr_list)
            assert pr_list is not None
            self.assertGreaterEqual(len(pr_list["result"]["prompts"]), 3)

            tools_list = handle_message({"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}}, root=tmp_path)
            self.assertIsNotNone(tools_list)
            assert tools_list is not None
            names = {t["name"] for t in tools_list["result"]["tools"]}
            self.assertTrue({"loto_ssvc", "loto_diff", "loto_intel_enrich"}.issubset(names))

    def test_pdf_unicode_html_and_plugins(self) -> None:
        html_out = render_printable_unicode_html(
            {"title": "Reporte Español — ñ, ü, λ, →", "findings": [{"finding_id": "F-1", "title": "Prueba Unicode: αβγ", "severity": "high"}]},
            lang="es",
            audience="executive",
        )
        self.assertIn("ñ, ü, λ, →", html_out)
        self.assertIn("αβγ", html_out)
        with tempfile.TemporaryDirectory() as tmp:
            pdf_path = pathlib.Path(tmp) / "report.pdf"
            result = export_pdf_unicode(
                {"title": "Reporte Español — ñ, ü", "assessment_id": "LOTO-TEST", "findings": [{"finding_id": "F-1", "title": "Prueba", "severity": "high"}]},
                pdf_path,
                lang="es",
                audience="executive",
            )
            self.assertIn(result["status"], {"exported", "fallback-printable-html"})
            self.assertTrue(pdf_path.is_file() or pdf_path.with_suffix(".print.html").is_file())
        self.assertIsInstance(registry(include_external=True), list)
        self.assertIsInstance(discover_external_plugins(), list)

    def test_aggregated_trends_without_individual_tracking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            first = pathlib.Path(tmp) / "first.json"
            second = pathlib.Path(tmp) / "second.json"
            first.write_text(json.dumps({
                "created_at": "2027-01-01T00:00:00Z",
                "findings": [{"severity": "high", "status": "open", "cwe": "CWE-79", "finding_id": "F-1"}],
            }), encoding="utf-8")
            second.write_text(json.dumps({
                "created_at": "2027-01-02T00:00:00Z",
                "findings": [{"severity": "critical", "status": "confirmed", "cwe": "CWE-79", "finding_id": "F-2"}],
            }), encoding="utf-8")
            result = aggregate_assessment_trends([first, second], min_cases=2)
            self.assertEqual(result["snapshots"], 2)
            self.assertEqual(result["tracking"], "none")
            self.assertTrue(result["privacy"]["individual_findings_removed"])
            combined = sum(item["severity"]["critical"] for item in result["series"])
            self.assertEqual(combined, 1)

    def test_inventory_builder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            (tmp_path / ".github" / "agents").mkdir(parents=True)
            (tmp_path / ".github" / "skills" / "demo-skill").mkdir(parents=True)
            (tmp_path / ".github" / "agents" / "alpha.agent.md").write_text("# alpha", encoding="utf-8")
            inv = build_project_inventory(tmp_path)
            self.assertEqual(inv["counts"], {"agents": 1, "skills": 1})


    def test_enhanced_timeline_case_and_review(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            source = tmp_path / "events.json"
            source.write_text(json.dumps({
                "timestamp": "2027-01-01T10:00:00+02:00",
                "type": "login",
                "host": "host-a",
                "message": "Login observed",
            }), encoding="utf-8")
            timeline = build_timeline([source], deduplication_window_seconds=0)
            self.assertTrue(timeline["events"][0]["timestamp"].endswith("Z"))
            correlation = correlate_events(timeline["events"], window_seconds=300)
            self.assertFalse(correlation["causality_inferred"])
            output = tmp_path / "timeline.stix"
            exported = export_timeline(timeline, output, "stix")
            self.assertIn(exported["format"], {"stix", "stix-2.1"})

            model = tmp_path / "case-model.json"
            init_case_model(model, "CASE-1")
            activity = add_case_entity(model, entity_type="activity", label="Login")
            asset = add_case_entity(model, entity_type="asset", label="host-a")
            add_case_relationship(model, source=activity["id"], target=asset["id"], relation="observed_on")
            add_evidence_record(
                model,
                evidence_id="E-1",
                sha256="0" * 64,
                collector="analyst-a",
                acquired_at="2027-01-01T08:00:00Z",
                location="evidence/log.json",
            )
            self.assertEqual(verify_case_model(model)["status"], "verified")

            collaboration = tmp_path / "collaboration.json"
            add_comment(collaboration, author="reviewer-a", text="Pending evidence review")
            request = request_two_person_review(
                collaboration,
                primary_reviewer="reviewer-a",
                required_secondary_reviewer="reviewer-b",
            )
            submit_review(
                collaboration,
                review_id=request["id"],
                reviewer="reviewer-a",
                decision="approved",
                rationale="Evidence sufficient",
            )
            submit_review(
                collaboration,
                review_id=request["id"],
                reviewer="reviewer-b",
                decision="approved",
                rationale="Confirmed by secondary review",
            )
            self.assertEqual(verify_review_status(collaboration)["status"], "verified")

    def test_rule_registry_versioning_and_comparison(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            registry = pathlib.Path(tmp) / "rules.json"
            rule_text = 'rule example {\n  strings:\n    $a = "test"\n  condition:\n    $a\n}'
            register_rule(
                registry,
                rule_format="yara",
                text=rule_text,
                rule_id="RULE-1",
                version="1.0.0",
            )
            register_rule(
                registry,
                rule_format="yara",
                text=rule_text + "\n",
                rule_id="RULE-1",
                version="1.0.1",
            )
            compared = compare_rule_versions(registry, "RULE-1", "1.0.0", "1.0.1")
            self.assertTrue(compared["changed"])


if __name__ == "__main__":
    unittest.main()
