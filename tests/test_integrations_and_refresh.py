"""Tests para conectores declarativos MCP, caché local TTL y loto intel refresh."""
from __future__ import annotations

import contextlib
import io
import json
import pathlib
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from loto.cli import main as cli_main
from loto.integrations import CONNECTORS, IndicatorCache, connector, request
from loto.intel import IntelStore, discover_catalog_files, refresh_catalogs, store_status


def _write_json(path: pathlib.Path, data: object) -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def _sample_kev(cve_id: str = "CVE-2024-0001") -> dict:
    return {
        "catalogVersion": "2024.01.01",
        "dateReleased": "2024-01-01T00:00:00Z",
        "vulnerabilities": [
            {
                "cveID": cve_id,
                "vendorProject": "Acme",
                "product": "Widget",
                "vulnerabilityName": "Test KEV entry",
                "dateAdded": "2024-01-01",
                "shortDescription": "Test description",
                "requiredAction": "Apply patch",
                "dueDate": "2024-02-01",
                "knownRansomwareCampaignUse": "Unknown",
            }
        ],
    }


def _sample_nvd(cve_id: str = "CVE-2024-0001") -> dict:
    return {
        "version": "2.0",
        "timestamp": "2024-01-02T00:00:00Z",
        "vulnerabilities": [
            {
                "cve": {
                    "id": cve_id,
                    "published": "2024-01-01T00:00:00Z",
                    "lastModified": "2024-01-02T00:00:00Z",
                    "vulnStatus": "Analyzed",
                    "descriptions": [{"lang": "en", "value": "Example NVD entry"}],
                }
            }
        ],
    }


def _sample_stix() -> dict:
    return {
        "type": "bundle",
        "id": "bundle--test",
        "objects": [
            {
                "type": "attack-pattern",
                "id": "attack-pattern--1",
                "name": "Command and Scripting Interpreter",
                "description": "Test technique",
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1059"}],
            }
        ],
    }


class IntegrationsAndCacheTests(unittest.TestCase):
    def test_new_connectors_present_and_disabled(self) -> None:
        expected = {
            "virustotal",
            "shodan",
            "github-advisories",
            "wazuh",
            "abuseipdb",
            "misp",
            "otx",
            "urlhaus",
            "malwarebazaar",
        }
        self.assertTrue(expected.issubset(CONNECTORS.keys()))
        for name in expected:
            cfg = connector(name)
            self.assertFalse(cfg["enabled"])
            self.assertEqual(cfg["approval"], "required")
            self.assertFalse(cfg["network_used"])

    def test_indicator_cache_ttl_and_purge(self) -> None:
        base_time = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            cache = IndicatorCache(pathlib.Path(tmp) / "cache.json", ttl_seconds=60)
            self.assertIsNone(cache.get("abuseipdb", "203.0.113.10", now=base_time))

            cache.set(
                "abuseipdb",
                "203.0.113.10",
                {"status": "ready-not-executed", "score": 42},
                now=base_time,
            )
            hit = cache.get("abuseipdb", "203.0.113.10", now=base_time + timedelta(seconds=30))
            self.assertIsNotNone(hit)
            assert hit is not None
            self.assertEqual(hit["result"]["score"], 42)

            self.assertIsNone(
                cache.get("abuseipdb", "203.0.113.10", now=base_time + timedelta(seconds=61))
            )
            stats_before = cache.stats(now=base_time + timedelta(seconds=61))
            self.assertEqual(stats_before["valid_entries"], 0)
            self.assertEqual(stats_before["expired_entries"], 1)

            purged = cache.purge_expired(now=base_time + timedelta(seconds=61))
            self.assertEqual(purged, 1)
            self.assertEqual(cache.stats(now=base_time)["total_entries"], 0)

    def test_request_uses_cache_only_for_ready_results(self) -> None:
        base_time = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            cache_path = pathlib.Path(tmp) / "indicator-cache.json"

            # Without approval it should not populate the cache
            blocked = request(
                "urlhaus",
                "example.org",
                "Pública",
                approved=False,
                secure_channel=True,
                now=base_time,
                cache_path=cache_path,
                cache_ttl=300,
            )
            self.assertFalse(blocked["cache_hit"])
            self.assertEqual(blocked["status"], "approval-required")
            self.assertEqual(IndicatorCache(cache_path).stats(now=base_time)["total_entries"], 0)

            # With approval + secure channel it stores in cache and next call is a hit
            first = request(
                "urlhaus",
                "example.org",
                "Pública",
                approved=True,
                secure_channel=True,
                now=base_time,
                cache_path=cache_path,
                cache_ttl=300,
            )
            self.assertFalse(first["cache_hit"])
            self.assertEqual(first["status"], "ready-not-executed")

            second = request(
                "urlhaus",
                "example.org",
                "Pública",
                approved=True,
                secure_channel=True,
                now=base_time + timedelta(seconds=10),
                cache_path=cache_path,
                cache_ttl=300,
            )
            self.assertTrue(second["cache_hit"])
            self.assertFalse(second["network_used"])
            self.assertEqual(second["connector"], "urlhaus")


class IntelRefreshTests(unittest.TestCase):
    def test_refresh_dry_run_apply_unchanged_and_update(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            db_path = root / "intel.sqlite"
            cat_dir = root / "catalogs"
            kev_path = _write_json(cat_dir / "kev.json", _sample_kev("CVE-2024-0001"))
            epss_path = cat_dir / "epss.csv"
            epss_path.write_text(
                "#model_version:v2023.03.01,score_date:2024-01-01\ncve,epss,percentile\nCVE-2024-0001,0.5,0.9\n",
                encoding="utf-8",
            )
            nvd_path = _write_json(cat_dir / "nvd.json", _sample_nvd("CVE-2024-0001"))
            stix_path = _write_json(cat_dir / "enterprise-attack-stix.json", _sample_stix())

            discovered = discover_catalog_files(cat_dir)
            self.assertEqual(set(discovered.keys()), {"kev", "epss", "nvd", "stix"})

            # 1. Dry-run before DB exists
            preview = refresh_catalogs(db_path, discovered, dry_run=True)
            self.assertEqual(preview["status"], "dry-run")
            self.assertFalse(preview["applied"])
            self.assertFalse(preview["network_used"])
            self.assertFalse(db_path.exists())
            self.assertEqual(preview["summary"]["new"], 4)
            for item in preview["changes"]:
                self.assertEqual(item["action"], "new")
                self.assertEqual(len(item["sha256"]), 64)
                self.assertGreater(item["size_bytes"], 0)
                self.assertEqual(item["planned_records"], 1)

            # 2. Apply refresh
            applied = refresh_catalogs(db_path, discovered, dry_run=False)
            self.assertEqual(applied["status"], "refreshed")
            self.assertTrue(applied["applied"])
            self.assertEqual(len(applied["results"]), 4)
            self.assertTrue(db_path.is_file())

            # 3. Dry-run again -> all unchanged
            unchanged = refresh_catalogs(db_path, discovered, dry_run=True)
            self.assertEqual(unchanged["summary"]["unchanged"], 4)
            for item in unchanged["changes"]:
                self.assertEqual(item["action"], "unchanged")
                self.assertEqual(item["sha256"], item["current_sha256"])

            # 4. Update KEV -> dry-run reports update with delta and different sha256
            kev_updated = _sample_kev("CVE-2024-0001")
            kev_updated["vulnerabilities"].append(_sample_kev("CVE-2024-0002")["vulnerabilities"][0])
            _write_json(kev_path, kev_updated)
            updated_plan = refresh_catalogs(db_path, {"kev": kev_path}, dry_run=True)
            self.assertEqual(updated_plan["summary"]["update"], 1)
            kev_change = updated_plan["changes"][0]
            self.assertEqual(kev_change["action"], "update")
            self.assertNotEqual(kev_change["sha256"], kev_change["current_sha256"])
            self.assertGreater(kev_change["size_delta_bytes"], 0)
            self.assertEqual(kev_change["planned_records"], 2)

            # Confirm DB wasn't modified by dry-run
            with IntelStore(db_path, read_only=True) as store:
                self.assertEqual(store_status(store)["counts"]["kev_entries"], 1)

            # Clean reference check for unused locals warning
            self.assertTrue(epss_path.is_file() and nvd_path.is_file() and stix_path.is_file())

    def test_refresh_handles_missing_and_invalid_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            db_path = root / "intel.sqlite"
            bad_kev = _write_json(root / "bad_kev.json", {"wrong": True})
            missing_nvd = root / "does_not_exist.json"

            plan = refresh_catalogs(
                db_path,
                {"kev": bad_kev, "nvd": missing_nvd},
                dry_run=True,
            )
            self.assertEqual(plan["summary"]["invalid"], 1)
            self.assertEqual(plan["summary"]["missing"], 1)
            by_type = {item["source_type"]: item for item in plan["changes"]}
            self.assertEqual(by_type["kev"]["action"], "invalid")
            self.assertEqual(by_type["nvd"]["action"], "missing")

    def test_cli_intel_refresh_dry_run_and_mcp_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            kev_path = _write_json(root / "kev.json", _sample_kev("CVE-2024-9999"))
            db_path = root / "intel.sqlite"
            cache_path = root / "mcp-cache.json"

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = cli_main(
                    ["intel", "refresh", "--db", str(db_path), "--kev", str(kev_path), "--dry-run"]
                )
            self.assertEqual(code, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["status"], "dry-run")
            self.assertEqual(payload["changes"][0]["source_type"], "kev")
            self.assertFalse(db_path.exists())

            buf_req = io.StringIO()
            with contextlib.redirect_stdout(buf_req):
                code_req = cli_main(
                    [
                        "mcp",
                        "request",
                        "malwarebazaar",
                        "--indicator",
                        "d41d8cd98f00b204e9800998ecf8427e",
                        "--approved",
                        "--secure-channel",
                        "--cache",
                        str(cache_path),
                    ]
                )
            self.assertEqual(code_req, 0)
            req_data = json.loads(buf_req.getvalue())
            self.assertEqual(req_data["connector"], "malwarebazaar")
            self.assertFalse(req_data["cache_hit"])

            buf_cache = io.StringIO()
            with contextlib.redirect_stdout(buf_cache):
                code_cache = cli_main(["mcp", "cache", "--cache", str(cache_path)])
            self.assertEqual(code_cache, 0)
            cache_data = json.loads(buf_cache.getvalue())
            self.assertEqual(cache_data["valid_entries"], 1)


if __name__ == "__main__":
    unittest.main()
