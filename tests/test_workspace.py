from __future__ import annotations

import contextlib
import io
import json
import pathlib
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from loto import cli
from loto.intel import discover_catalog_files
from loto.workspace import latest_library_snapshot, resolve_workspace, validate_workspace


def _create_workspace(
    root: pathlib.Path,
    *,
    language: str = "es",
    profile: str = "Lab",
    expired: bool = False,
) -> pathlib.Path:
    ws = root / ".loto-local"
    ws.mkdir(parents=True)
    names = (
        ("autorizaciones", "backups", "cache", "historial-chats", "inventario", "plantillas", "resultados")
        if language == "es"
        else ("authorizations", "backups", "cache", "chat-history", "inventory", "templates", "results")
    )
    for name in names:
        (ws / name).mkdir()
    lib = ws / ("inventario" if language == "es" else "inventory") / ("biblioteca" if language == "es" else "library")
    lib.mkdir(parents=True)

    auth_dir = ws / ("autorizaciones" if language == "es" else "authorizations")
    delta = timedelta(days=-2) if expired else timedelta(days=2)
    valid_until = (datetime.now(timezone.utc) + delta).isoformat()
    (auth_dir / "execution-authorization.json").write_text(
        json.dumps({"schema_version": "1.0", "enabled": True, "valid_until": valid_until}),
        encoding="utf-8",
    )

    config = {
        "schema_version": "1.1",
        "workspace": str(ws.resolve()),
        "language": language,
        "profile": profile,
        "audit_required": True,
    }
    (ws / "workspace.json").write_text(json.dumps(config, indent=2), encoding="utf-8")
    return ws


class WorkspaceTests(unittest.TestCase):
    def test_resolve_workspace_spanish_and_english(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            ws_es = _create_workspace(tmp_path / "es_repo", language="es", profile="Lab")
            resolved_es = resolve_workspace(tmp_path / "es_repo", require_config=True)
            self.assertIsNotNone(resolved_es)
            assert resolved_es is not None
            self.assertEqual(resolved_es.workspace, ws_es.resolve())
            self.assertEqual(resolved_es.results.name, "resultados")
            self.assertEqual(resolved_es.authorizations.name, "autorizaciones")
            self.assertEqual(resolved_es.chat_history.name, "historial-chats")
            self.assertEqual(resolved_es.inventory.name, "inventario")
            self.assertEqual(resolved_es.library.name, "biblioteca")
            self.assertEqual(resolved_es.templates.name, "plantillas")
            self.assertEqual(resolved_es.policy["active_scans"], "allowed-within-authorized-lab")

            ws_en = _create_workspace(tmp_path / "en_repo", language="en", profile="Production")
            resolved_en = resolve_workspace(tmp_path / "en_repo", require_config=True)
            self.assertIsNotNone(resolved_en)
            assert resolved_en is not None
            self.assertEqual(resolved_en.workspace, ws_en.resolve())
            self.assertEqual(resolved_en.results.name, "results")
            self.assertEqual(resolved_en.library.name, "library")
            self.assertEqual(resolved_en.policy["active_scans"], "approval-required")

    def test_resolve_workspace_missing_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            self.assertIsNone(resolve_workspace(tmp_path))
            with self.assertRaisesRegex(ValueError, "No existe la configuración"):
                resolve_workspace(tmp_path, require_config=True)

    def test_discover_catalog_files_prefers_latest_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lib = pathlib.Path(tmp) / "biblioteca"
            old_snap = lib / "snapshot-20261201T000000Z-aaaa"
            new_snap = lib / "snapshot-20261220T000000Z-bbbb"
            old_snap.mkdir(parents=True)
            new_snap.mkdir(parents=True)
            (old_snap / "kev.json").write_text("{}", encoding="utf-8")
            (new_snap / "kev.json").write_text("{}", encoding="utf-8")
            (new_snap / "epss.csv.gz").write_bytes(b"")
            (new_snap / "nvd.sqlite").write_bytes(b"")

            self.assertEqual(latest_library_snapshot(lib), new_snap)
            found = discover_catalog_files(lib)
            self.assertEqual(found["kev"], new_snap / "kev.json")
            self.assertEqual(found["epss"], new_snap / "epss.csv.gz")
            self.assertEqual(found["nvd"], new_snap / "nvd.sqlite")

    def test_discover_catalog_files_flat_and_recursive_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            flat = tmp_path / "flat"
            flat.mkdir()
            (flat / "kev.json").write_text("{}", encoding="utf-8")
            self.assertEqual(discover_catalog_files(flat)["kev"], flat / "kev.json")

            nested = tmp_path / "nested" / "sub"
            nested.mkdir(parents=True)
            (nested / "osv_advisories.json").write_text("[]", encoding="utf-8")
            self.assertEqual(discover_catalog_files(tmp_path / "nested")["osv"], nested / "osv_advisories.json")

    def test_validate_workspace_flags_expired_and_stale(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            ws = _create_workspace(tmp_path, language="es", profile="Lab", expired=True)
            snap = ws / "inventario" / "biblioteca" / "snapshot-20261201T000000Z-test"
            snap.mkdir()
            stale_time = (datetime.now(timezone.utc) - timedelta(days=20)).isoformat()
            (snap / "snapshot.json").write_text(
                json.dumps(
                    {
                        "version": "1.0",
                        "downloaded_at": stale_time,
                        "sources": {
                            "kev": {"as_of": "2026-12-01"},
                            "nvd": {"pages": [{"as_of": "2026-12-02"}]},
                        },
                    }
                ),
                encoding="utf-8",
            )
            (ws / "historial-chats" / "INDEX.md").write_text("Resumen \ufffd roto", encoding="utf-8")

            report = validate_workspace(tmp_path, max_catalog_age_days=7)
            self.assertEqual(report["status"], "ok_with_warnings")
            self.assertTrue(report["authorizations"]["expired"])
            self.assertFalse(report["authorizations"]["active"])
            self.assertTrue(report["library"]["stale"])
            self.assertEqual(report["library"]["sources"]["nvd"]["as_of"], "2026-12-02")
            self.assertFalse(report["chat_history"]["encoding_ok"])
            self.assertTrue(any("vencidas" in w for w in report["warnings"]))
            self.assertTrue(any("snapshot local" in w for w in report["warnings"]))

    def test_cli_workspace_status_and_validate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            _create_workspace(tmp_path, language="es", profile="Lab")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["workspace", "status", "--root", str(tmp_path)])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["language"], "es")
            self.assertTrue(payload["folders"]["results"].endswith("resultados"))

            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = cli.main(["workspace", "validate", "--root", str(tmp_path)])
            self.assertEqual(rc2, 0)
            report = json.loads(buf2.getvalue())
            self.assertIn(report["status"], {"ok", "ok_with_warnings"})


if __name__ == "__main__":
    unittest.main()
