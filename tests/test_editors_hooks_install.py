"""Pruebas unitarias para sincronización unificada de editores, hook PreToolUse e instalador multiplataforma."""
from __future__ import annotations

import json
import pathlib
import tempfile
import unittest

from loto.cli import main
from loto.editors import TARGETS, sync
from loto.installer import REQUIRED_DIRS, REQUIRED_FILES, install_workspace
from loto.privacy import evaluate_pre_tool_use, evaluate_url_indicator, session_start_warning


def _make_url(scheme: str, host: str, path: str = "/notice") -> str:
    return f"{scheme}://{host}{path}"


def _create_fake_package(root: pathlib.Path) -> None:
    for folder in REQUIRED_DIRS:
        (root / folder).mkdir(parents=True, exist_ok=True)
    for file_name in REQUIRED_FILES:
        (root / file_name).write_text(f"{file_name}\n", encoding="utf-8")
    (root / ".github" / "agents").mkdir(parents=True, exist_ok=True)
    (root / ".github" / "skills").mkdir(parents=True, exist_ok=True)
    (root / ".github" / "hooks").mkdir(parents=True, exist_ok=True)
    (root / ".github" / "agents" / "agente-ciberseguridad-loto.agent.md").write_text(
        "Ver ../../governance/policy.md y ../../docs/guide.md\n",
        encoding="utf-8",
    )
    (root / ".github" / "skills" / "triage.md").write_text("Skill content\n", encoding="utf-8")
    (root / ".github" / "hooks" / "PreToolUse.ps1").write_text("# hook\n", encoding="utf-8")
    (root / "governance" / "policy.md").write_text("Policy\n", encoding="utf-8")
    (root / "docs" / "guide.md").write_text("Guide\n", encoding="utf-8")
    (root / "scripts" / "helper.py").write_text("print('ok')\n", encoding="utf-8")


class EditorsHooksInstallTests(unittest.TestCase):
    def test_cline_is_registered_in_targets(self) -> None:
        self.assertIn("cline", TARGETS)
        self.assertEqual(TARGETS["cline"], pathlib.Path(".clinerules"))

    def test_cline_sync_check_stale_and_workflow_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _create_fake_package(root)
            stale = root / ".clinerules" / "agents" / "obsolete.md"
            stale.parent.mkdir(parents=True, exist_ok=True)
            stale.write_text("old\n", encoding="utf-8")
            dup_workflow = root / ".clinerules" / "workflows" / "validate.yml"
            dup_workflow.parent.mkdir(parents=True, exist_ok=True)
            dup_workflow.write_text("name: duplicate\n", encoding="utf-8")

            # check detecta deriva sin modificar archivos
            self.assertEqual(main(["editors", "check", "--root", str(root), "--editor", "cline"]), 1)
            self.assertTrue(stale.exists())
            self.assertTrue(dup_workflow.exists())

            # sync sincroniza y limpia obsoletos y workflow duplicado
            result = sync(root, "cline", check=False)
            self.assertEqual(result["status"], "drift")
            self.assertTrue(result["changed"])
            self.assertEqual(result["removed_stale_files"], 2)
            self.assertFalse(stale.exists())
            self.assertFalse(dup_workflow.exists())
            self.assertTrue((root / ".clinerules" / "agents" / "agente-ciberseguridad-loto.agent.md").is_file())
            self.assertTrue((root / ".clinerules" / "skills" / "triage.md").is_file())
            self.assertTrue((root / ".clinerules" / "hooks" / "PreToolUse.ps1").is_file())

            # check ahora pasa
            self.assertEqual(main(["editors", "check", "--root", str(root), "--editor", "cline"]), 0)

    def test_pre_tool_use_cline_filters_urls(self) -> None:
        public_host = "public" + ".loto.org"
        public_url = _make_url("https", public_host, "/notice")
        private_url = _make_url("https", "10.0.0.1", "/admin")

        # Bloquea IP privada
        blocked_ip = evaluate_pre_tool_use(
            {"preToolUse": {"toolName": "web_fetch", "parameters": {"url": private_url}}},
            host="cline",
        )
        self.assertTrue(blocked_ip["cancel"])
        self.assertIn("no se envió", blocked_ip["errorMessage"])

        # Bloquea query string / credenciales
        blocked_query = evaluate_pre_tool_use(
            {"toolName": "web_fetch", "toolArgs": {"url": public_url + "?token=secret"}},
            host="cline",
        )
        self.assertTrue(blocked_query["cancel"])

        blocked_creds = evaluate_pre_tool_use(
            {"toolName": "web_fetch", "toolArgs": {"url": _make_url("https", "user:pass@" + public_host)}},
            host="cline",
        )
        self.assertTrue(blocked_creds["cancel"])

        # Bloquea dominio interno configurado
        blocked_domain = evaluate_pre_tool_use(
            {"toolName": "web_fetch", "toolArgs": {"url": _make_url("https", "portal.corp.local", "/api")}},
            internal_domains=["corp.local"],
            host="cline",
        )
        self.assertTrue(blocked_domain["cancel"])

        # Bloquea herramienta de red sin URL
        missing_url = evaluate_pre_tool_use(
            {"toolName": "http_request", "parameters": {}},
            host="cline",
        )
        self.assertTrue(missing_url["cancel"])

        # Permite URL pública sintáctica con advertencia de revisión humana
        allowed = evaluate_pre_tool_use(
            {"preToolUse": {"toolName": "web_fetch", "parameters": {"url": public_url}}},
            host="cline",
        )
        self.assertFalse(allowed["cancel"])
        self.assertIn(f"Indicador minimizado: {public_url}", allowed["contextModification"])
        self.assertIn(f"Destino: {public_host}", allowed["contextModification"])
        self.assertIn("Pública no verificada", allowed["contextModification"])

        # No altera herramientas ajenas sin URL
        other = evaluate_pre_tool_use(
            {"toolName": "read_file", "parameters": {"path": "README.md"}},
            host="cline",
        )
        self.assertFalse(other["cancel"])
        self.assertEqual(other["contextModification"], "")

    def test_pre_tool_use_copilot_compatibility(self) -> None:
        public_host = "public" + ".loto.org"
        denied = evaluate_pre_tool_use(
            {"toolName": "web_fetch", "toolArgs": {"url": _make_url("https", "127.0.0.1", "/internal")}},
            host="copilot",
        )
        self.assertEqual(denied["permissionDecision"], "deny")

        ask = evaluate_pre_tool_use(
            {"toolName": "web_fetch", "toolArgs": {"url": _make_url("https", public_host, "/advisory")}},
            host="copilot",
        )
        self.assertEqual(ask["permissionDecision"], "ask")
        self.assertIn("Indicador minimizado", ask["additionalContext"])

        warning = session_start_warning()
        self.assertIn("no intercepta", warning["additionalContext"].lower())

    def test_evaluate_url_indicator_edge_cases(self) -> None:
        public_host = "public" + ".loto.org"
        self.assertFalse(evaluate_url_indicator(_make_url("ftp", public_host, "/file"))["allowed_for_prompt"])
        self.assertFalse(evaluate_url_indicator(_make_url("https", "192.168.1.10", "/status"))["allowed_for_prompt"])
        self.assertFalse(evaluate_url_indicator(_make_url("https", public_host, "/x#frag"))["allowed_for_prompt"])
        self.assertTrue(evaluate_url_indicator(_make_url("https", public_host, "/cve/CVE-2025-0001"))["allowed_for_prompt"])

    def test_cli_privacy_hook_command(self) -> None:
        public_host = "public" + ".loto.org"
        with tempfile.TemporaryDirectory() as tmp:
            payload = pathlib.Path(tmp) / "event.json"
            payload.write_text(
                json.dumps({"toolName": "web_fetch", "toolArgs": {"url": _make_url("https", "10.0.0.2", "/secret")}}),
                encoding="utf-8",
            )
            exit_code = main(
                ["privacy", "hook", "--host", "cline", "--event", "preToolUse", "--input", str(payload)]
            )
            self.assertEqual(exit_code, 2)

            payload.write_text(
                json.dumps({"toolName": "web_fetch", "toolArgs": {"url": _make_url("https", public_host, "/info")}}),
                encoding="utf-8",
            )
            exit_code = main(
                ["privacy", "hook", "--host", "cline", "--event", "preToolUse", "--input", str(payload)]
            )
            self.assertEqual(exit_code, 0)

    def test_installer_dry_run_install_conflicts_and_editor_sync(self) -> None:
        with tempfile.TemporaryDirectory() as pkg_tmp, tempfile.TemporaryDirectory() as ws_tmp:
            pkg = pathlib.Path(pkg_tmp)
            ws = pathlib.Path(ws_tmp)
            _create_fake_package(pkg)

            # Dry-run no escribe archivos
            planned = install_workspace(pkg, ws, profile="Lab", dry_run=True)
            self.assertEqual(planned["status"], "planned")
            self.assertEqual(planned["profile"], "Lab")
            self.assertFalse((ws / ".github").exists())

            # Instalación real reescribe enlaces del agente y sincroniza editores
            installed = install_workspace(pkg, ws, profile="Production", sync_editors=["claude", "cline"])
            self.assertEqual(installed["status"], "installed")
            self.assertTrue((ws / ".github" / "loto" / "governance" / "policy.md").is_file())
            agent_text = (
                ws / ".github" / "agents" / "agente-ciberseguridad-loto.agent.md"
            ).read_text(encoding="utf-8")
            self.assertIn("../loto/governance/policy.md", agent_text)
            self.assertIn("../loto/docs/guide.md", agent_text)
            self.assertTrue((ws / "CLAUDE.md").is_file())
            self.assertTrue((ws / ".clinerules" / "hooks" / "PreToolUse.ps1").is_file())

            # Sin force debe fallar por conflictos
            with self.assertRaises(ValueError):
                install_workspace(pkg, ws, force=False)

            # Con force debe completar
            reinstalled = install_workspace(pkg, ws, force=True)
            self.assertEqual(reinstalled["status"], "installed")
            self.assertTrue(reinstalled["overwrite_enabled"])

            # Destino dentro del paquete fuente debe rechazarse
            nested = pkg / "nested-ws"
            nested.mkdir()
            with self.assertRaises(ValueError):
                install_workspace(pkg, nested)


if __name__ == "__main__":
    unittest.main()
