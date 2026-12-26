import gzip
import io
import json
import os
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone

ROOT = pathlib.Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "src"))

from loto.cli import main
from loto.crypto_store import (
    EncryptionError,
    decrypt_bytes,
    encrypt_bytes,
    is_encrypted,
    is_encrypted_file,
    read_maybe_encrypted_file,
    write_encrypted_file,
)
from loto.handoff import inspect_handoff, purge_handoff, read_handoff, write_handoff
from loto.intel import (
    IntelStore,
    decrypt_database_file,
    encrypt_database_file,
    has_fts5,
    ingest_epss,
    ingest_inventory,
    ingest_kev,
    ingest_nvd,
    ingest_osv,
    ingest_stix,
    lookup_indicator,
    search_inventory,
    store_status,
)


class CryptoStoreTests(unittest.TestCase):
    def test_encrypt_decrypt_roundtrip_and_aad(self):
        plain = b"sensitive-loto-payload-123"
        blob = encrypt_bytes(plain, "correct-horse-battery", aad=b"ctx:1", iterations=10_000)
        self.assertTrue(is_encrypted(blob))
        self.assertNotIn(plain, blob)
        self.assertEqual(decrypt_bytes(blob, "correct-horse-battery", aad=b"ctx:1"), plain)

        with self.assertRaises(EncryptionError):
            decrypt_bytes(blob, "wrong-passphrase", aad=b"ctx:1")
        with self.assertRaises(EncryptionError):
            decrypt_bytes(blob, "correct-horse-battery", aad=b"ctx:2")

    def test_detects_tampered_ciphertext(self):
        blob = bytearray(encrypt_bytes(b"hello world", "pass-1234", iterations=10_000))
        blob[-1] ^= 0xFF
        with self.assertRaises(EncryptionError):
            decrypt_bytes(bytes(blob), "pass-1234")

    def test_file_helpers(self):
        with tempfile.TemporaryDirectory() as root:
            path = pathlib.Path(root) / "secret.lotoenc"
            write_encrypted_file(path, b"secret-bytes", "secret-pass", aad=b"f1", iterations=10_000)
            self.assertTrue(is_encrypted_file(path))
            data, was_enc = read_maybe_encrypted_file(path, "secret-pass", aad=b"f1")
            self.assertTrue(was_enc)
            self.assertEqual(data, b"secret-bytes")
            with self.assertRaises(EncryptionError):
                read_maybe_encrypted_file(path, None, aad=b"f1")


class IntelSqliteFts5Tests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(has_fts5(), "SQLite FTS5 must be available in Python stdlib")

    def _populate_catalogs(self, store: IntelStore, root: pathlib.Path) -> None:
        kev_path = root / "kev.json"
        kev_path.write_text(
            json.dumps(
                {
                    "catalogVersion": "2026.12.25",
                    "dateReleased": "2026-12-25T00:00:00Z",
                    "count": 1,
                    "vulnerabilities": [
                        {
                            "cveID": "CVE-2026-1234",
                            "vendorProject": "Acme",
                            "product": "EdgeGate",
                            "vulnerabilityName": "EdgeGate RCE",
                            "dateAdded": "2026-12-01",
                            "shortDescription": "Remote code execution in EdgeGate.",
                            "requiredAction": "Apply vendor patch.",
                            "dueDate": "2026-12-22",
                            "knownRansomwareCampaignUse": "Unknown",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        epss_path = root / "epss.csv.gz"
        with gzip.open(epss_path, "wt", encoding="utf-8", newline="") as stream:
            stream.write("#model_version:v2025.03.14,score_date:2026-12-25\n")
            stream.write("cve,epss,percentile\n")
            stream.write("CVE-2026-1234,0.87321,0.99123\n")

        nvd_path = root / "nvd.json"
        nvd_path.write_text(
            json.dumps(
                {
                    "format": "NVD_CVE",
                    "version": "2.0",
                    "timestamp": "2026-12-25T00:00:00Z",
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": "CVE-2026-1234",
                                "published": "2026-11-15T00:00:00Z",
                                "lastModified": "2026-12-02T00:00:00Z",
                                "vulnStatus": "Analyzed",
                                "descriptions": [{"lang": "en", "value": "Command injection in Acme EdgeGate 3.x."}],
                                "weaknesses": [{"description": [{"lang": "en", "value": "CWE-78"}]}],
                                "metrics": {
                                    "cvssMetricV31": [
                                        {"cvssData": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}
                                    ]
                                },
                                "configurations": [
                                    {
                                        "nodes": [
                                            {"cpeMatch": [{"criteria": "cpe:2.3:a:acme:edgegate:3.1:*:*:*:*:*:*:*"}]}
                                        ]
                                    }
                                ],
                            }
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )

        osv_path = root / "osv.json"
        osv_path.write_text(
            json.dumps(
                {
                    "id": "GHSA-test-1234-5678",
                    "aliases": ["CVE-2026-1234"],
                    "summary": "EdgeGate SDK vulnerable to command injection",
                    "details": "Upgrade acme-edgegate to 3.2.0 or later.",
                    "modified": "2026-12-03T00:00:00Z",
                    "affected": [{"package": {"ecosystem": "PyPI", "name": "acme-edgegate"}}],
                    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
                }
            ),
            encoding="utf-8",
        )

        stix_path = root / "enterprise-attack.json"
        stix_path.write_text(
            json.dumps(
                {
                    "type": "bundle",
                    "id": "bundle--synthetic",
                    "objects": [
                        {
                            "type": "intrusion-set",
                            "id": "intrusion-set--g1",
                            "name": "APT29",
                            "aliases": ["Cozy Bear"],
                            "description": "Synthetic intrusion set.",
                            "external_references": [{"source_name": "mitre-attack", "external_id": "G0016"}],
                        },
                        {
                            "type": "attack-pattern",
                            "id": "attack-pattern--t1",
                            "name": "PowerShell",
                            "description": "Command and scripting interpreter via PowerShell.",
                            "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
                            "external_references": [{"source_name": "mitre-attack", "external_id": "T1059.001"}],
                        },
                        {
                            "type": "relationship",
                            "id": "relationship--r1",
                            "relationship_type": "uses",
                            "source_ref": "intrusion-set--g1",
                            "target_ref": "attack-pattern--t1",
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )

        self.assertEqual(ingest_kev(store, kev_path)["records"], 1)
        self.assertEqual(ingest_epss(store, epss_path)["records"], 1)
        self.assertEqual(ingest_nvd(store, nvd_path)["records"], 1)
        self.assertEqual(ingest_osv(store, osv_path)["records"], 1)
        self.assertEqual(ingest_stix(store, stix_path)["objects"], 2)

    def test_inventory_indexing_search_and_staleness(self):
        with tempfile.TemporaryDirectory() as root:
            root_path = pathlib.Path(root)
            inv = root_path / "inventario"
            inv.mkdir()
            note = inv / "notice.txt"
            note.write_text("Alerta sintetica CVE-2026-1234 en EdgeGate", encoding="utf-8")
            (inv / "binary.exe").write_bytes(b"MZ\x90\x00")
            (inv / "bad_utf8.txt").write_bytes(b"\xff\xfe\xff")

            db = root_path / "intel.sqlite"
            with IntelStore(db) as store:
                res = ingest_inventory(store, inv)
                self.assertEqual(res["status"], "partial")
                self.assertEqual(res["indexed"], 1)
                found = search_inventory(store, "CVE-2026-1234")
                self.assertEqual(found["count"], 1)
                self.assertEqual(found["matches"][0]["source_state"], "current")
                self.assertIsNotNone(found["matches"][0]["excerpt"])

                note.write_text("Contenido modificado sin reindexar", encoding="utf-8")
                stale = search_inventory(store, "CVE-2026-1234")
                self.assertEqual(stale["matches"][0]["source_state"], "stale")
                self.assertIsNone(stale["matches"][0]["excerpt"])

                note.unlink()
                missing = search_inventory(store, "CVE-2026-1234")
                self.assertEqual(missing["matches"][0]["source_state"], "missing")
                self.assertIsNone(missing["matches"][0]["excerpt"])

    def test_inventory_indexes_gz_and_sqlite(self):
        import contextlib
        import sqlite3

        with tempfile.TemporaryDirectory() as root:
            root_path = pathlib.Path(root)
            inv = root_path / "snapshot"
            inv.mkdir()
            gz_file = inv / "epss.csv.gz"
            with gzip.open(gz_file, "wt", encoding="utf-8", newline="") as stream:
                stream.write("cve,epss,percentile\nCVE-2026-5555,0.50,0.90\n")
            sqlite_file = inv / "nvd.sqlite"
            with contextlib.closing(sqlite3.connect(str(sqlite_file))) as src:
                src.execute("CREATE TABLE metadata (name TEXT, value TEXT)")
                src.execute("INSERT INTO metadata VALUES ('as_of', '2026-12-08')")
                src.execute("CREATE TABLE cves (id TEXT)")
                src.execute("INSERT INTO cves VALUES ('CVE-2026-5555')")
                src.commit()
            (inv / "notes.md").write_text("Revision local CVE-2026-5555", encoding="utf-8")

            db = root_path / "intel.sqlite"
            with IntelStore(db) as store:
                res = ingest_inventory(store, inv)
                self.assertEqual(res["status"], "indexed")
                self.assertEqual(res["indexed"], 3)
                self.assertEqual(search_inventory(store, "CVE-2026-5555")["count"], 2)
                self.assertEqual(search_inventory(store, "2026-12-08")["count"], 1)

    def test_cross_lookup_across_all_catalogs(self):
        with tempfile.TemporaryDirectory() as root:
            root_path = pathlib.Path(root)
            inv = root_path / "inventario"
            inv.mkdir()
            (inv / "case.txt").write_text("Asset web-01 running EdgeGate affected by CVE-2026-1234", encoding="utf-8")
            db = root_path / "intel.sqlite"
            with IntelStore(db) as store:
                ingest_inventory(store, inv)
                self._populate_catalogs(store, root_path)
                status = store_status(store)
                self.assertEqual(status["counts"]["kev_entries"], 1)
                self.assertEqual(status["counts"]["epss_entries"], 1)
                self.assertEqual(status["counts"]["nvd_entries"], 1)
                self.assertEqual(status["counts"]["osv_entries"], 1)
                self.assertEqual(status["counts"]["attack_objects"], 2)

                cve = lookup_indicator(store, "CVE-2026-1234")
                self.assertTrue(cve["found"])
                self.assertEqual(cve["lookup_type"], "cve")
                self.assertEqual(cve["kev"]["product"], "EdgeGate")
                self.assertAlmostEqual(cve["epss"]["epss_score"], 0.87321)
                self.assertEqual(cve["nvd"]["cvss_score"], 9.8)
                self.assertEqual(cve["osv"][0]["osv_id"], "GHSA-test-1234-5678")
                self.assertEqual(len(cve["inventory_mentions"]), 1)

                cpe = lookup_indicator(store, "cpe:2.3:a:acme:edgegate:3.1")
                self.assertTrue(cpe["found"])
                self.assertEqual(cpe["cves"][0]["cve_id"], "CVE-2026-1234")

                group = lookup_indicator(store, "G0016")
                self.assertTrue(group["found"])
                self.assertEqual(group["object"]["name"], "APT29")
                self.assertEqual(group["related"][0]["external_id"], "T1059.001")

                osv = lookup_indicator(store, "GHSA-test-1234-5678")
                self.assertTrue(osv["found"])
                self.assertIn("CVE-2026-1234", osv["advisory"]["aliases"])

                fts = lookup_indicator(store, "EdgeGate")
                self.assertTrue(fts["found"])
                self.assertEqual(fts["lookup_type"], "fts")
                self.assertTrue(fts["intel_matches"])
                self.assertTrue(fts["inventory_matches"])

    def test_encrypted_sqlite_store_roundtrip(self):
        with tempfile.TemporaryDirectory() as root:
            root_path = pathlib.Path(root)
            plain_db = root_path / "intel.sqlite"
            enc_db = root_path / "intel.sqlite.lotoenc"
            dec_db = root_path / "intel-dec.sqlite"
            with IntelStore(plain_db) as store:
                self._populate_catalogs(store, root_path)

            encrypt_database_file(plain_db, enc_db, "vault-pass-99", iterations=10_000)
            self.assertTrue(is_encrypted_file(enc_db))

            with self.assertRaises(EncryptionError):
                with IntelStore(enc_db, passphrase="wrong", read_only=True):
                    pass

            with IntelStore(enc_db, passphrase="vault-pass-99", read_only=True) as store:
                res = lookup_indicator(store, "CVE-2026-1234")
                self.assertTrue(res["found"])

            decrypt_database_file(enc_db, dec_db, "vault-pass-99")
            with IntelStore(dec_db, read_only=True) as store:
                self.assertEqual(store_status(store)["counts"]["kev_entries"], 1)


class HandoffTests(unittest.TestCase):
    def _payload(self):
        return {
            "classification": "Confidencial",
            "objective": "Triage sintético",
            "origin": "Blue",
            "destination": "DFIR",
            "facts": ["Alerta sintética"],
            "inferences": ["Pendiente"],
            "evidence_refs": ["EVID-1"],
            "actions": [],
            "pending": ["Verificar"],
            "decisions": [],
            "limits": ["Sin tráfico"],
        }

    def test_encrypted_handoff_lifecycle(self):
        with tempfile.TemporaryDirectory() as root:
            target = pathlib.Path(root) / "handoff-case-1.json"
            written = write_handoff(
                target,
                "case-1",
                self._payload(),
                passphrase="handoff-secret-key",
                encrypt=True,
                iterations=10_000,
            )
            self.assertTrue(written["encrypted"])
            self.assertTrue(is_encrypted_file(target))
            self.assertNotIn(b"Triage", target.read_bytes())

            with self.assertRaises(EncryptionError):
                read_handoff(target, "case-1", passphrase="wrong")

            read_res = read_handoff(target, "case-1", passphrase="handoff-secret-key", iterations=10_000)
            self.assertEqual(read_res["revision"], 2)
            self.assertTrue(read_res["encrypted"])
            self.assertEqual(read_res["payload"]["evidence_refs"], ["EVID-1"])

            with self.assertRaises(ValueError):
                write_handoff(
                    target,
                    "case-1",
                    self._payload(),
                    expected_revision=1,
                    passphrase="handoff-secret-key",
                )

            inspected = inspect_handoff(target, "case-1", passphrase="handoff-secret-key")
            self.assertEqual(inspected["status"], "vigente")
            self.assertTrue(inspected["encrypted"])

            with self.assertRaises(ValueError):
                purge_handoff(target, "case-1", expected_revision=2, confirm_purge=True, passphrase="handoff-secret-key")

    def test_plaintext_handoff_and_purge_after_expiry(self):
        with tempfile.TemporaryDirectory() as root:
            target = pathlib.Path(root) / "handoff-case-2.json"
            write_handoff(target, "case-2", self._payload(), retention_days=1)
            env = json.loads(target.read_text(encoding="utf-8"))
            old = datetime.now(timezone.utc) - timedelta(days=5)
            env["created_at"] = old.isoformat()
            env["last_activity_at"] = old.isoformat()
            env["expires_at"] = (old + timedelta(days=1)).isoformat()
            target.write_text(json.dumps(env), encoding="utf-8")

            self.assertEqual(inspect_handoff(target, "case-2")["status"], "pendiente_de_purga")
            with self.assertRaises(ValueError):
                purge_handoff(target, "case-2", expected_revision=1, confirm_purge=False)
            purged = purge_handoff(target, "case-2", expected_revision=1, confirm_purge=True)
            self.assertEqual(purged["status"], "purged")
            self.assertFalse(target.exists())


class CliIntelAndHandoffTests(unittest.TestCase):
    def test_cli_intel_lookup_and_handoff(self):
        with tempfile.TemporaryDirectory() as root:
            root_path = pathlib.Path(root)
            db = root_path / "loto-intel.sqlite"
            kev = root_path / "kev.json"
            kev.write_text(
                json.dumps(
                    {
                        "catalogVersion": "1.0",
                        "dateReleased": "2026-12-25T00:00:00Z",
                        "count": 1,
                        "vulnerabilities": [
                            {
                                "cveID": "CVE-2026-9999",
                                "vendorProject": "Demo",
                                "product": "Router",
                                "vulnerabilityName": "Demo Bug",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["intel", "ingest", "kev", str(kev), "--db", str(db)])
            self.assertEqual(rc, 0)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["intel", "lookup", "CVE-2026-9999", "--db", str(db)])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertTrue(payload["found"])
            self.assertEqual(payload["kev"]["product"], "Router")

            old_env = os.environ.get("LOTO_ENCRYPTION_KEY")
            os.environ["LOTO_ENCRYPTION_KEY"] = "cli-test-passphrase"
            try:
                in_file = root_path / "payload.json"
                in_file.write_text(
                    json.dumps(
                        {
                            "classification": "Interna",
                            "objective": "Handoff CLI",
                            "origin": "SOC",
                            "destination": "IR",
                            "facts": ["F1"],
                            "inferences": [],
                            "evidence_refs": ["E1"],
                            "actions": [],
                            "pending": [],
                            "decisions": [],
                            "limits": [],
                        }
                    ),
                    encoding="utf-8",
                )
                ho = root_path / "handoff.json"
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(main(["handoff", "write", str(ho), "--case-id", "c1", "--input", str(in_file), "--encrypt"]), 0)
                buf = io.StringIO()
                with redirect_stdout(buf):
                    self.assertEqual(main(["handoff", "inspect", str(ho), "--case-id", "c1"]), 0)
                self.assertTrue(json.loads(buf.getvalue())["encrypted"])
            finally:
                if old_env is None:
                    os.environ.pop("LOTO_ENCRYPTION_KEY", None)
                else:
                    os.environ["LOTO_ENCRYPTION_KEY"] = old_env


if __name__ == "__main__":
    unittest.main()
