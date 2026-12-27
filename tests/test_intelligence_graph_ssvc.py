import gzip
import io
import json
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import date

ROOT = pathlib.Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "src"))

from loto.assessment import schema_errors
from loto.cli import main
from loto.graph import build_graph, write_graph
from loto.intel import (
    IntelStore,
    ingest_epss,
    ingest_kev,
    ingest_nvd,
    ingest_osv,
    ingest_stix,
    refresh_catalogs,
)
from loto.ssvc import apply_ssvc_policy, load_policy


class AttackPathGraphTests(unittest.TestCase):
    def _sample_doc(self) -> dict:
        return {
            "asset_context": [
                {"asset_id": "ASSET-WEB", "hostname": "web.example.local", "exposure": "internet", "criticality": "critical"},
                {"asset_id": "ASSET-DB", "hostname": "db.example.local", "exposure": "internal", "criticality": "high"},
            ],
            "findings": [
                {
                    "finding_id": "F-001",
                    "title": "Command Injection in EdgeGate",
                    "severity": "critical",
                    "confidence": "high",
                    "asset_refs": ["ASSET-WEB"],
                    "source_refs": ["SRC-1"],
                    "vulnerability_metadata": {
                        "cve": {"ids": ["CVE-2026-1234"]},
                        "cwe": {"ids": ["CWE-78"]},
                        "capec": {"patterns": [{"id": "CAPEC-88", "name": "OS Command Injection"}]},
                        "kev": {"status": "listed"},
                        "cvss": {"base_score": 9.8},
                        "epss": {"score": 0.87},
                    },
                    "reporting": {
                        "attack_mapping": {
                            "mappings": [
                                {"technique_id": "T1059", "subtechnique_id": "T1059.001", "technique": "PowerShell", "tactic": "execution", "confidence": "high"}
                            ]
                        },
                        "ssvc": {"decision": "Act"},
                        "governance": {"sla": {"target_date": "2026-12-30"}},
                    },
                },
                {
                    "finding_id": "F-002",
                    "title": "Secondary Shell Script Flaw",
                    "severity": "high",
                    "confidence": "medium",
                    "asset_refs": ["ASSET-DB"],
                    "source_refs": ["SRC-1"],
                    "vulnerability_metadata": {
                        "cwe": {"ids": ["CWE-78"]},
                    },
                },
            ],
        }

    def test_graph_includes_cwe_capec_attack_and_choke_points(self):
        graph = build_graph(self._sample_doc())
        types = {n["id"]: n["type"] for n in graph["nodes"]}
        self.assertEqual(types["ASSET-WEB"], "asset")
        self.assertEqual(types["F-001"], "finding")
        self.assertEqual(types["CWE-78"], "cwe")
        self.assertEqual(types["CAPEC-88"], "capec")
        self.assertEqual(types["T1059.001"], "attack")

        rels = {(e["from"], e["to"], e["relationship"]) for e in graph["edges"]}
        self.assertIn(("ASSET-WEB", "F-001", "has-finding"), rels)
        self.assertIn(("F-001", "CWE-78", "exhibits-weakness"), rels)
        self.assertIn(("CWE-78", "CAPEC-88", "enables-pattern"), rels)
        self.assertIn(("CAPEC-88", "T1059.001", "maps-to-attack"), rels)

        choke_ids = {cp["id"] for cp in graph["choke_points"]}
        self.assertIn("CWE-78", choke_ids)
        self.assertEqual(graph["summary"]["kev_listed_findings"], 1)

    def test_graph_html_is_interactive_svg_without_cdn(self):
        with tempfile.TemporaryDirectory() as root:
            out = pathlib.Path(root) / "graph"
            summary = write_graph(self._sample_doc(), out)
            self.assertEqual(summary["status"], "generated")
            self.assertFalse(summary["network_used"])
            page = (out / "graph.html").read_text(encoding="utf-8")
            self.assertIn("<svg id=\"graph\"", page)
            self.assertIn("kev-only", page)
            self.assertIn("sev-filters", page)
            self.assertIn("choke-only", page)
            self.assertNotIn("https://", page)
            self.assertNotIn("http://cdn", page)
            mmd = (out / "graph.mmd").read_text(encoding="utf-8")
            self.assertIn("flowchart LR", mmd)
            self.assertIn("exhibits-weakness", mmd)

    def test_identity_attack_paths_bloodhound_and_cloud_iam(self):
        doc = self._sample_doc()
        doc["bloodhound"] = {
            "data": [
                {
                    "ObjectIdentifier": "S-1-5-21-1000-512",
                    "Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL", "highvalue": True},
                    "kind": "group",
                    "Members": [{"ObjectIdentifier": "S-1-5-21-1000-1105"}],
                    "Aces": [{"PrincipalSID": "S-1-5-21-1000-1104", "RightName": "GenericAll"}],
                },
                {
                    "ObjectIdentifier": "S-1-5-21-1000-1105",
                    "Properties": {"name": "SVC-DEPLOY@CORP.LOCAL"},
                    "kind": "user",
                    "Aces": [{"PrincipalSID": "S-1-5-21-1000-1104", "RightName": "ForceChangePassword"}],
                },
            ]
        }
        doc["identity_relations"] = [
            {
                "from": "arn:aws:iam::123456789012:user/dev",
                "to": "arn:aws:iam::123456789012:role/AdminRole",
                "relationship": "iam:PassRole",
                "provider": "aws",
            },
            {
                "from": "arn:aws:iam::123456789012:role/AdminRole",
                "to": "arn:aws:iam::123456789012:policy/AdministratorAccess",
                "relationship": "AttachRolePolicy",
                "provider": "aws",
            },
            {
                "from": "app-ci@onmicrosoft.com",
                "to": "GlobalAdmin",
                "relationship": "RoleAssignment",
                "provider": "azure",
            },
            {
                "from": "ci-runner@proj.iam.gserviceaccount.com",
                "to": "prod-admin@proj.iam.gserviceaccount.com",
                "relationship": "iam.serviceAccountTokenCreator",
                "provider": "gcp",
            },
        ]
        graph = build_graph(doc)
        types = {n["id"]: n["type"] for n in graph["nodes"]}
        self.assertEqual(types["S-1-5-21-1000-512"], "identity")
        self.assertEqual(types["arn:aws:iam::123456789012:role/AdminRole"], "identity")
        self.assertEqual(types["app-ci@onmicrosoft.com"], "identity")
        self.assertEqual(types["ci-runner@proj.iam.gserviceaccount.com"], "identity")

        summary = graph["summary"]
        self.assertEqual(summary["nodes_by_type"]["identity"], 10)
        self.assertEqual(summary["escalation_edge_count"], 7)
        for prov in ("ad", "aws", "azure", "gcp"):
            self.assertGreaterEqual(summary["identity_nodes_by_provider"].get(prov, 0), 1)
            self.assertGreaterEqual(summary["escalation_edges_by_provider"].get(prov, 0), 1)

        id_choke_ids = {cp["id"] for cp in graph["identity_choke_points"]}
        self.assertIn("S-1-5-21-1000-512", id_choke_ids)
        self.assertIn("arn:aws:iam::123456789012:role/AdminRole", id_choke_ids)
        self.assertEqual(summary["identity_choke_point_count"], len(graph["identity_choke_points"]))

        with tempfile.TemporaryDirectory() as root:
            out = pathlib.Path(root) / "graph-id"
            res = write_graph(doc, out)
            self.assertGreaterEqual(res["identity_choke_points"], 2)
            self.assertFalse(res["network_used"])
            mmd = (out / "graph.mmd").read_text(encoding="utf-8")
            self.assertIn("==>|", mmd)
            self.assertIn("(id-choke)", mmd)
            page = (out / "graph.html").read_text(encoding="utf-8")
            self.assertIn("identity-only", page)
            self.assertIn("s-id-chokes", page)
            self.assertNotIn("https://", page)



class SsvcPolicyTests(unittest.TestCase):
    def _base_assessment(self) -> dict:
        with tempfile.TemporaryDirectory() as root:
            src = pathlib.Path(root) / "in.json"
            src.write_text(
                json.dumps(
                    {
                        "findings": [
                            {
                                "finding_id": "F-1",
                                "title": "KEV issue CVE-2026-1234",
                                "severity": "high",
                                "asset": "edge.acme.local",
                                "cve_ids": ["CVE-2026-1234"],
                                "kev_status": "listed",
                                "kev_date_added": "2026-12-01",
                                "kev_due_date": "2026-12-28",
                                "kev_checked_at": "2026-12-25T00:00:00Z",
                                "epss_score": 0.85,
                                "epss_percentile": 0.99,
                                "epss_date": "2026-12-25",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            out = pathlib.Path(root) / "assessment.json"
            self.assertEqual(main(["import", str(src), "--output", str(out)]), 0)
            return json.loads(out.read_text(encoding="utf-8"))

    def test_yaml_policy_and_kev_due_date(self):
        with tempfile.TemporaryDirectory() as root:
            policy_path = pathlib.Path(root) / "policy.yaml"
            policy_path.write_text(
                """
policy_id: POLICY-ACME-01
name: Política Acme
version: "2.0"
stakeholder: deployer
respect_kev_due_date: true
sla_days:
  Act: 10
  Attend: 30
  Track*: 90
  Track: 180
asset_overrides:
  edge.acme.local:
    criticality: critical
    exposure: internet
rules:
  - id: acme-kev-internet
    when:
      kev: [listed]
      exposure_in: [open, external]
    decision: Act
    rationale: Prioridad máxima por KEV expuesto.
""",
                encoding="utf-8",
            )
            pol = load_policy(policy_path)
            doc = self._base_assessment()
            res = apply_ssvc_policy(doc, pol, as_of=date(2026, 12, 26))
            self.assertEqual(res["evaluated"], 1)
            self.assertEqual(res["decisions"]["Act"], 1)
            finding = doc["findings"][0]
            self.assertEqual(finding["reporting"]["ssvc"]["decision"], "Act")
            self.assertEqual(finding["reporting"]["governance"]["sla"]["policy_ref"], "POLICY-ACME-01")
            # KEV due date 2026-12-28 is earlier than 2026-12-26 + 10 days
            self.assertEqual(finding["reporting"]["governance"]["sla"]["target_date"], "2026-12-28")
            self.assertEqual(schema_errors(doc), [])

    def test_json_policy_loading(self):
        with tempfile.TemporaryDirectory() as root:
            policy_path = pathlib.Path(root) / "policy.json"
            policy_path.write_text(
                json.dumps({
                    "policy_id": "POLICY-JSON-01",
                    "sla_days": {"Act": 3, "Attend": 14, "Track*": 45, "Track": 120},
                    "default_decision": "Track*",
                    "rules": [],
                }),
                encoding="utf-8",
            )
            pol = load_policy(policy_path)
            doc = self._base_assessment()
            res = apply_ssvc_policy(doc, pol, as_of=date(2026, 12, 26))
            self.assertEqual(res["decisions"]["Track*"], 1)
            self.assertEqual(schema_errors(doc), [])


class IntelIncrementalAndEnrichTests(unittest.TestCase):
    def _write_fixtures(self, root: pathlib.Path) -> dict[str, pathlib.Path]:
        kev = root / "kev.json"
        kev.write_text(
            json.dumps({
                "catalogVersion": "2026.12.25",
                "dateReleased": "2026-12-25T00:00:00Z",
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2026-1234",
                        "vendorProject": "Acme",
                        "product": "EdgeGate",
                        "vulnerabilityName": "EdgeGate RCE",
                        "dateAdded": "2026-12-01",
                        "shortDescription": "RCE in EdgeGate.",
                        "requiredAction": "Patch.",
                        "dueDate": "2026-12-29",
                        "knownRansomwareCampaignUse": "Known",
                    }
                ],
            }),
            encoding="utf-8",
        )
        epss = root / "epss.csv.gz"
        with gzip.open(epss, "wt", encoding="utf-8", newline="") as stream:
            stream.write("#model_version:v2025.03.14,score_date:2026-12-25\n")
            stream.write("cve,epss,percentile\n")
            stream.write("CVE-2026-1234,0.87321,0.99123\n")
        nvd = root / "nvd.json"
        nvd.write_text(
            json.dumps({
                "version": "2.0",
                "timestamp": "2026-12-25T00:00:00Z",
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2026-1234",
                            "published": "2026-11-15T00:00:00Z",
                            "lastModified": "2026-12-02T00:00:00Z",
                            "vulnStatus": "Analyzed",
                            "descriptions": [{"lang": "en", "value": "Command injection."}],
                            "weaknesses": [{"description": [{"lang": "en", "value": "CWE-78"}]}],
                            "metrics": {
                                "cvssMetricV31": [
                                    {"cvssData": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}
                                ]
                            },
                        }
                    }
                ],
            }),
            encoding="utf-8",
        )
        osv = root / "osv.json"
        osv.write_text(
            json.dumps({
                "id": "GHSA-test-1234-5678",
                "aliases": ["CVE-2026-1234"],
                "summary": "EdgeGate command injection",
                "modified": "2026-12-03T00:00:00Z",
                "affected": [{"package": {"ecosystem": "PyPI", "name": "acme-edgegate"}}],
            }),
            encoding="utf-8",
        )
        stix = root / "enterprise-attack.json"
        stix.write_text(
            json.dumps({
                "type": "bundle",
                "id": "bundle--1",
                "objects": [
                    {
                        "type": "attack-pattern",
                        "id": "attack-pattern--t1",
                        "name": "PowerShell",
                        "description": "Scripting via PowerShell.",
                        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
                        "external_references": [{"source_name": "mitre-attack", "external_id": "T1059.001"}],
                    }
                ],
            }),
            encoding="utf-8",
        )
        return {"kev": kev, "epss": epss, "nvd": nvd, "osv": osv, "stix": stix}

    def test_incremental_ingest_and_refresh_with_osv(self):
        with tempfile.TemporaryDirectory() as root:
            root_path = pathlib.Path(root)
            fixtures = self._write_fixtures(root_path)
            db = root_path / "intel.sqlite"

            with IntelStore(db) as store:
                r1 = ingest_kev(store, fixtures["kev"], incremental=True)
                self.assertEqual(r1["status"], "ingested")
                self.assertEqual(r1["added"], 1)
                r2 = ingest_kev(store, fixtures["kev"], incremental=True)
                self.assertEqual(r2["status"], "unchanged")
                self.assertEqual(r2["added"], 0)

                # Update KEV with a second entry and verify differential count
                kev_data = json.loads(fixtures["kev"].read_text(encoding="utf-8"))
                kev_data["vulnerabilities"].append({
                    "cveID": "CVE-2026-9999",
                    "vendorProject": "Beta",
                    "product": "Proxy",
                    "vulnerabilityName": "Proxy Bypass",
                    "dateAdded": "2026-12-20",
                    "shortDescription": "Auth bypass.",
                    "requiredAction": "Update.",
                    "dueDate": "2027-01-10",
                    "knownRansomwareCampaignUse": "Unknown",
                })
                fixtures["kev"].write_text(json.dumps(kev_data), encoding="utf-8")
                r3 = ingest_kev(store, fixtures["kev"], incremental=True)
                self.assertEqual(r3["status"], "ingested")
                self.assertEqual(r3["added"], 1)
                self.assertEqual(r3["unchanged"], 1)

                self.assertEqual(ingest_epss(store, fixtures["epss"], incremental=True)["added"], 1)
                self.assertEqual(ingest_epss(store, fixtures["epss"], incremental=True)["status"], "unchanged")
                self.assertEqual(ingest_nvd(store, fixtures["nvd"], incremental=True)["added"], 1)
                self.assertEqual(ingest_osv(store, fixtures["osv"], incremental=True)["added"], 1)
                self.assertEqual(ingest_stix(store, fixtures["stix"], incremental=True)["added"], 1)

            dry = refresh_catalogs(db, fixtures, dry_run=True, incremental=True)
            self.assertEqual(dry["summary"]["unchanged"], 5)

    def test_quick_pipeline_with_intel_db_and_ssvc_policy(self):
        with tempfile.TemporaryDirectory() as root:
            root_path = pathlib.Path(root)
            fixtures = self._write_fixtures(root_path)
            db = root_path / "intel.sqlite"
            with IntelStore(db) as store:
                ingest_kev(store, fixtures["kev"])
                ingest_epss(store, fixtures["epss"])
                ingest_nvd(store, fixtures["nvd"])
                ingest_osv(store, fixtures["osv"])
                ingest_stix(store, fixtures["stix"])

            scan_input = root_path / "scan.json"
            scan_input.write_text(
                json.dumps({
                    "findings": [
                        {
                            "title": "EdgeGate exploitation CVE-2026-1234 via T1059.001",
                            "severity": "high",
                            "asset": "edge.acme.local",
                        }
                    ]
                }),
                encoding="utf-8",
            )
            policy_path = root_path / "policy.yaml"
            policy_path.write_text(
                """
policy_id: POLICY-ORG
asset_overrides:
  edge.acme.local:
    criticality: critical
    exposure: internet
""",
                encoding="utf-8",
            )
            out_dir = root_path / "out"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main([
                    "quick", str(scan_input),
                    "--output", str(out_dir),
                    "--intel-db", str(db),
                    "--ssvc-policy", str(policy_path),
                ])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["intel_enrichment"]["kev_hits"], 1)
            self.assertEqual(payload["intel_enrichment"]["epss_hits"], 1)
            self.assertEqual(payload["intel_enrichment"]["nvd_hits"], 1)
            self.assertEqual(payload["intel_enrichment"]["osv_hits"], 1)
            self.assertEqual(payload["intel_enrichment"]["attack_hits"], 1)
            self.assertEqual(payload["ssvc_summary"]["decisions"]["Act"], 1)

            doc = json.loads((out_dir / "assessment.json").read_text(encoding="utf-8"))
            self.assertEqual(schema_errors(doc), [])
            self.assertTrue((out_dir / "graph" / "graph.html").exists())
            dashboard_html = (out_dir / "dashboard.html").read_text(encoding="utf-8")
            self.assertIn('href="graph/graph.html"', dashboard_html)
            graph_json = json.loads((out_dir / "graph" / "graph.json").read_text(encoding="utf-8"))
            node_ids = {n["id"] for n in graph_json["nodes"]}
            self.assertIn("CWE-78", node_ids)
            self.assertIn("T1059.001", node_ids)

    def test_skipped_older_for_nvd_and_osv_incremental(self):
        with tempfile.TemporaryDirectory() as root:
            root_path = pathlib.Path(root)
            fixtures = self._write_fixtures(root_path)
            db = root_path / "intel.sqlite"
            with IntelStore(db) as store:
                ingest_nvd(store, fixtures["nvd"], incremental=True)
                ingest_osv(store, fixtures["osv"], incremental=True)

                older_nvd = root_path / "nvd-old.json"
                nvd_data = json.loads(fixtures["nvd"].read_text(encoding="utf-8"))
                nvd_data["vulnerabilities"][0]["cve"]["lastModified"] = "2026-11-01T00:00:00Z"
                older_nvd.write_text(json.dumps(nvd_data), encoding="utf-8")
                nvd_res = ingest_nvd(store, older_nvd, incremental=True)
                self.assertEqual(nvd_res["skipped_older"], 1)
                self.assertEqual(nvd_res["updated"], 0)

                older_osv = root_path / "osv-old.json"
                osv_data = json.loads(fixtures["osv"].read_text(encoding="utf-8"))
                osv_data["modified"] = "2026-11-01T00:00:00Z"
                older_osv.write_text(json.dumps(osv_data), encoding="utf-8")
                osv_res = ingest_osv(store, older_osv, incremental=True)
                self.assertEqual(osv_res["skipped_older"], 1)
                self.assertEqual(osv_res["updated"], 0)

    def test_cli_intel_enrich_and_standalone_ssvc_with_example_policy(self):
        with tempfile.TemporaryDirectory() as root:
            root_path = pathlib.Path(root)
            fixtures = self._write_fixtures(root_path)
            db = root_path / "intel.sqlite"
            with IntelStore(db) as store:
                ingest_kev(store, fixtures["kev"])
                ingest_epss(store, fixtures["epss"])
                ingest_nvd(store, fixtures["nvd"])
                ingest_osv(store, fixtures["osv"])
                ingest_stix(store, fixtures["stix"])

            raw_in = root_path / "raw.json"
            raw_in.write_text(
                json.dumps({"findings": [{"title": "EdgeGate CVE-2026-1234 T1059.001", "severity": "high", "asset": "edge.example.local"}]}),
                encoding="utf-8",
            )
            imported = root_path / "imported.json"
            enriched = root_path / "enriched.json"
            prioritized = root_path / "prioritized.json"

            self.assertEqual(main(["import", str(raw_in), "--output", str(imported)]), 0)
            buf_enrich = io.StringIO()
            with redirect_stdout(buf_enrich):
                rc = main(["intel", "enrich", str(imported), "--db", str(db), "--output", str(enriched)])
            self.assertEqual(rc, 0)
            enrich_summary = json.loads(buf_enrich.getvalue())
            self.assertEqual(enrich_summary["findings_enriched"], 1)
            self.assertEqual(enrich_summary["kev_hits"], 1)

            example_policy = ROOT / "docs" / "ssvc-policy.example.yaml"
            buf_ssvc = io.StringIO()
            with redirect_stdout(buf_ssvc):
                rc = main(["ssvc", str(enriched), "--policy", str(example_policy), "--output", str(prioritized)])
            self.assertEqual(rc, 0)
            ssvc_summary = json.loads(buf_ssvc.getvalue())
            self.assertEqual(ssvc_summary["policy_id"], "POLICY-SSVC-ORG-EXAMPLE")
            self.assertEqual(ssvc_summary["decisions"]["Act"], 1)
            doc = json.loads(prioritized.read_text(encoding="utf-8"))
            self.assertEqual(schema_errors(doc), [])


if __name__ == "__main__":
    unittest.main()
