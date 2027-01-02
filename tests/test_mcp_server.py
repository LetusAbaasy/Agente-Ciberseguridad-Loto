"""Pruebas para el servidor MCP stdio local y el adaptador de transporte opt-in."""
from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from loto.cases import init_case
from loto.cli import main as cli_main
from loto.integrations import (
    DestinationRateLimiter,
    IndicatorCache,
    TransportPolicy,
    TransportResponse,
    UrllibTransport,
    _NoRedirectHandler,
    _build_connector_request,
    execute_request,
)
from loto.intel import IntelStore, ingest_kev
from loto.mcp_server import TOOLS, handle_message, serve_stdio


def _write_json(path: pathlib.Path, data: object) -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def _sample_assessment() -> dict:
    return {
        "schema_version": "1.1",
        "assessment_id": "LOTO-MCP-001",
        "title": "Evaluación MCP",
        "classification": "Interna",
        "created_at": "2026-01-01T00:00:00+00:00",
        "profile": "fast-triage",
        "policy": {"external_queries": "approval-required", "active_scans": "blocked"},
        "findings": [
            {
                "id": "F-001",
                "title": "Vulnerabilidad crítica de prueba",
                "severity": "critical",
                "cve": ["CVE-2024-0001"],
                "cwe": ["CWE-79"],
                "asset": "web-01",
            }
        ],
    }


def _sample_kev() -> dict:
    return {
        "catalogVersion": "2024.01.01",
        "dateReleased": "2024-01-01T00:00:00Z",
        "vulnerabilities": [
            {
                "cveID": "CVE-2024-0001",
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


class _FakeTransport:
    def __init__(self, responses: list[TransportResponse | Exception]) -> None:
        self._responses = list(responses)
        self.calls: list[dict] = []

    def send(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict | None = None,
        body: bytes | None = None,
        timeout: float = 10.0,
    ) -> TransportResponse:
        self.calls.append({"url": url, "method": method, "headers": headers, "timeout": timeout})
        if not self._responses:
            raise AssertionError("No hay más respuestas simuladas.")
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class McpServerTests(unittest.TestCase):
    def test_initialize_ping_list_and_stdio_loop(self) -> None:
        messages = [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
            "{bad json",
        ]
        inp = io.StringIO("\n".join(messages) + "\n")
        out = io.StringIO()
        code = serve_stdio(input_stream=inp, output_stream=out)
        self.assertEqual(code, 0)

        lines = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
        # Notification produces no response -> 4 responses total
        self.assertEqual(len(lines), 4)
        self.assertEqual(lines[0]["id"], 1)
        self.assertEqual(lines[0]["result"]["protocolVersion"], "2025-03-26")
        self.assertEqual(lines[0]["result"]["serverInfo"]["name"], "loto-mcp")
        self.assertEqual(lines[1], {"jsonrpc": "2.0", "id": 2, "result": {}})
        tool_names = {tool["name"] for tool in lines[2]["result"]["tools"]}
        self.assertEqual(
            tool_names,
            {
                "loto_validate",
                "loto_import",
                "loto_intel_lookup",
                "loto_rule_validate",
                "loto_graph",
                "loto_case_inspect",
                "loto_charts",
                "loto_diff",
                "loto_ssvc",
                "loto_ssvc_evaluate",
                "loto_intel_enrich",
                "loto_sanitize_preview",
                "loto_trends",
            },
        )
        for tool in TOOLS:
            self.assertTrue(tool["annotations"]["readOnlyHint"])
        self.assertEqual(lines[3]["error"]["code"], -32700)

    def test_read_only_tools_and_root_confinement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            assessment_path = _write_json(root / "assessment.json", _sample_assessment())
            kev_path = _write_json(root / "kev.json", _sample_kev())
            db_path = root / "intel.sqlite"
            with IntelStore(db_path) as store:
                ingest_kev(store, kev_path)

            case_dir = root / "case-01"
            init_case(case_dir, "CASE-01")

            # loto_validate
            res_val = handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {"name": "loto_validate", "arguments": {"path": "assessment.json"}},
                },
                root=root,
            )
            assert res_val is not None
            self.assertFalse(res_val["result"]["isError"])
            self.assertTrue(res_val["result"]["structuredContent"]["read_only"])

            # loto_import (in-memory only)
            res_imp = handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {"name": "loto_import", "arguments": {"path": str(assessment_path)}},
                },
                root=root,
            )
            assert res_imp is not None
            self.assertFalse(res_imp["result"]["isError"])
            self.assertFalse(res_imp["result"]["structuredContent"]["written_to_disk"])

            # loto_intel_lookup
            res_intel = handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "tools/call",
                    "params": {
                        "name": "loto_intel_lookup",
                        "arguments": {"query": "CVE-2024-0001", "db": "intel.sqlite"},
                    },
                },
                root=root,
            )
            assert res_intel is not None
            self.assertFalse(res_intel["result"]["isError"])
            self.assertFalse(res_intel["result"]["structuredContent"]["network_used"])

            # loto_rule_validate (inline)
            res_rule = handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 13,
                    "method": "tools/call",
                    "params": {
                        "name": "loto_rule_validate",
                        "arguments": {
                            "format": "suricata",
                            "content": 'alert tcp any any -> any any (msg:"Test"; sid:1000001; rev:1;)',
                        },
                    },
                },
                root=root,
            )
            assert res_rule is not None
            self.assertFalse(res_rule["result"]["isError"])
            self.assertTrue(res_rule["result"]["structuredContent"]["read_only"])

            # loto_graph (in-memory)
            res_graph = handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 14,
                    "method": "tools/call",
                    "params": {
                        "name": "loto_graph",
                        "arguments": {"path": "assessment.json", "include_mermaid": True},
                    },
                },
                root=root,
            )
            assert res_graph is not None
            self.assertFalse(res_graph["result"]["isError"])
            self.assertIn("mermaid", res_graph["result"]["structuredContent"])
            self.assertFalse(res_graph["result"]["structuredContent"]["written_to_disk"])

            # loto_case_inspect
            res_case = handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 15,
                    "method": "tools/call",
                    "params": {"name": "loto_case_inspect", "arguments": {"case_directory": "case-01"}},
                },
                root=root,
            )
            assert res_case is not None
            self.assertFalse(res_case["result"]["isError"])
            self.assertEqual(res_case["result"]["structuredContent"]["manifest"]["status"], "verified")

            # Path traversal outside --root must be rejected
            res_escape = handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 16,
                    "method": "tools/call",
                    "params": {"name": "loto_validate", "arguments": {"path": "../outside.json"}},
                },
                root=root,
            )
            assert res_escape is not None
            self.assertTrue(res_escape["result"]["isError"])


class OptInTransportTests(unittest.TestCase):
    def test_transport_disabled_by_default(self) -> None:
        fake = _FakeTransport([TransportResponse(200, {"ok": True})])
        result = execute_request(
            "virustotal",
            "example.org",
            "Pública",
            approved=True,
            secure_channel=True,
            transport=fake,
        )
        self.assertEqual(result["status"], "ready-not-executed")
        self.assertEqual(result["reason"], "transport-disabled")
        self.assertFalse(result["executed"])
        self.assertFalse(result["network_used"])
        self.assertEqual(fake.calls, [])

    def test_lab_profile_requires_signed_authorization_before_transport(self) -> None:
        fake = _FakeTransport([TransportResponse(200, {"ok": True})])
        result = execute_request(
            "virustotal",
            "CVE-2026-1234",
            "Pública",
            approved=True,
            secure_channel=True,
            profile="lab",
            policy=TransportPolicy(enabled=True, allowed_destinations=("api.virustotal.com",)),
            transport=fake,
        )
        self.assertEqual(result["status"], "approval-required")
        self.assertEqual(result["reason"], "signed-lab-approval-required")
        self.assertFalse(result["network_used"])
        self.assertEqual(fake.calls, [])

    def test_strict_allowlist_and_private_host_guard(self) -> None:
        fake = _FakeTransport([TransportResponse(200, {"ok": True})])
        policy = TransportPolicy(enabled=True, allowed_destinations=("api.virustotal.com",))
        blocked = execute_request(
            "virustotal",
            "example.org",
            "Pública",
            destination="evil.example.net",
            approved=True,
            secure_channel=True,
            policy=policy,
            transport=fake,
        )
        self.assertEqual(blocked["status"], "destination-not-allowlisted")
        self.assertFalse(blocked["network_used"])
        self.assertEqual(fake.calls, [])

        # Private endpoint blocked unless allow_private_destinations=True
        private_policy = TransportPolicy(enabled=True, allowed_destinations=("127.0.0.1",))
        ssrf_blocked = execute_request(
            "wazuh",
            "alert-1",
            "Interna",
            destination="127.0.0.1",
            approved=True,
            secure_channel=True,
            policy=private_policy,
            transport=fake,
        )
        self.assertEqual(ssrf_blocked["status"], "destination-blocked")
        self.assertEqual(ssrf_blocked["reason"], "private-or-loopback-destination-blocked")
        self.assertEqual(fake.calls, [])

    def test_retry_backoff_retry_after_and_cache_ttl(self) -> None:
        base_time = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        sleeps: list[float] = []
        fake = _FakeTransport(
            [
                TransportResponse(429, {"error": "rate_limited"}, headers={"Retry-After": "2"}),
                TransportResponse(503, {"error": "unavailable"}),
                TransportResponse(200, {"score": 88, "verdict": "malicious"}),
            ]
        )
        policy = TransportPolicy(
            enabled=True,
            rate_limit_per_minute=10,
            max_retries=3,
            base_backoff_seconds=0.5,
            max_backoff_seconds=10.0,
        )
        with tempfile.TemporaryDirectory() as tmp:
            cache_path = pathlib.Path(tmp) / "indicator-cache.json"
            first = execute_request(
                "abuseipdb",
                "203.0.113.10",
                "Pública",
                approved=True,
                secure_channel=True,
                policy=policy,
                transport=fake,
                cache_path=cache_path,
                cache_ttl=120,
                now=base_time,
                sleeper=sleeps.append,
            )
            self.assertEqual(first["status"], "executed")
            self.assertTrue(first["executed"])
            self.assertTrue(first["network_used"])
            self.assertFalse(first["cache_hit"])
            self.assertEqual(first["attempts"], 3)
            self.assertEqual(first["data"]["score"], 88)
            self.assertEqual(sleeps, [2.0, 1.0])

            # Cached call must NOT hit transport again
            second = execute_request(
                "abuseipdb",
                "203.0.113.10",
                "Pública",
                approved=True,
                secure_channel=True,
                policy=policy,
                transport=fake,
                cache_path=cache_path,
                cache_ttl=120,
                now=base_time + timedelta(seconds=30),
                sleeper=sleeps.append,
            )
            self.assertTrue(second["cache_hit"])
            self.assertFalse(second["network_used"])
            self.assertEqual(len(fake.calls), 3)
            self.assertEqual(IndicatorCache(cache_path).stats(now=base_time)["valid_entries"], 1)

    def test_rate_limiter_sliding_window(self) -> None:
        now_val = [100.0]
        sleeps: list[float] = []

        def fake_clock() -> float:
            return now_val[0]

        def fake_sleep(seconds: float) -> None:
            sleeps.append(seconds)
            now_val[0] += seconds

        limiter = DestinationRateLimiter(
            requests_per_minute=2,
            window_seconds=60.0,
            clock=fake_clock,
            sleeper=fake_sleep,
        )
        self.assertEqual(limiter.acquire("api.shodan.io"), 0.0)
        now_val[0] += 10.0
        self.assertEqual(limiter.acquire("api.shodan.io"), 0.0)
        waited = limiter.acquire("api.shodan.io")
        self.assertEqual(waited, 50.0)
        self.assertEqual(sleeps, [50.0])

    def test_urllib_transport_guards_and_redirects(self) -> None:
        transport = UrllibTransport(require_https=True)
        with self.assertRaises(ValueError):
            transport.send("http" + "://" + "example.org" + "/api")
        with self.assertRaises(ValueError):
            transport.send("ftp" + "://" + "example.org" + "/resource")
        handler = _NoRedirectHandler()
        self.assertIsNone(handler.redirect_request(None, None, 302, "Found", {}, "https" + "://" + "example.org" + "/"))

    def test_build_connector_request_profiles(self) -> None:
        url_vt, method_vt, headers_vt, body_vt = _build_connector_request(
            "virustotal",
            "example.org",
            "example.org",
            api_key="test-vt-key",
        )
        self.assertIn("/api/v3/search", url_vt)
        self.assertEqual(method_vt, "GET")
        self.assertEqual(headers_vt["x-apikey"], "test-vt-key")
        self.assertIsNone(body_vt)

        sample_url = "https" + "://" + "example.org" + "/bad?token=secret"
        url_uh, method_uh, headers_uh, body_uh = _build_connector_request(
            "urlhaus",
            sample_url,
            "example.org",
        )
        self.assertTrue(url_uh.endswith("/v1/url/"))
        self.assertEqual(method_uh, "POST")
        self.assertEqual(headers_uh["Content-Type"], "application/x-www-form-urlencoded")
        assert body_uh is not None
        self.assertNotIn(b"token", body_uh)

        url_misp, method_misp, headers_misp, body_misp = _build_connector_request(
            "misp",
            "203.0.113.10",
            "misp.corp.local",
            api_key="misp-key",
        )
        self.assertTrue(url_misp.endswith("/attributes/restSearch"))
        self.assertEqual(method_misp, "POST")
        self.assertEqual(headers_misp["Authorization"], "misp-key")
        assert body_misp is not None
        self.assertEqual(json.loads(body_misp.decode("utf-8")), {"value": "203.0.113.10"})

    def test_cli_mcp_request_execute_opt_in(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache_path = pathlib.Path(tmp) / "cache.json"
            with mock.patch.dict(os.environ, {"LOTO_TEST_VT_KEY": "fake-key"}, clear=False):
                with mock.patch.object(
                    UrllibTransport,
                    "send",
                    return_value=TransportResponse(200, {"data": "ok"}),
                ) as mocked_send:
                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf):
                        code = cli_main(
                            [
                                "mcp",
                                "request",
                                "virustotal",
                                "--indicator",
                                "example.org",
                                "--approved",
                                "--secure-channel",
                                "--execute",
                                "--api-key-env",
                                "LOTO_TEST_VT_KEY",
                                "--cache",
                                str(cache_path),
                            ]
                        )
                    self.assertEqual(code, 0)
                    payload = json.loads(buf.getvalue())
                    self.assertEqual(payload["status"], "executed")
                    self.assertTrue(payload["executed"])
                    self.assertTrue(payload["network_used"])
                    self.assertEqual(mocked_send.call_count, 1)
                    called_headers = mocked_send.call_args.kwargs["headers"]
                    self.assertEqual(called_headers["x-apikey"], "fake-key")

    def test_mcp_serve_subprocess_smoke(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_json(root / "assessment.json", _sample_assessment())
            src_dir = pathlib.Path(__file__).resolve().parent.parent / "src"
            env = dict(os.environ)
            env["PYTHONPATH"] = str(src_dir)
            requests_payload = "\n".join(
                [
                    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                    json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {"name": "loto_validate", "arguments": {"path": "assessment.json"}},
                        }
                    ),
                ]
            ) + "\n"
            proc = subprocess.run(
                [sys.executable, "-m", "loto", "mcp", "serve", "--root", str(root)],
                input=requests_payload,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            lines = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
            self.assertEqual(len(lines), 3)
            self.assertEqual(lines[0]["result"]["serverInfo"]["name"], "loto-mcp")
            self.assertEqual(len(lines[1]["result"]["tools"]), 13)
            self.assertFalse(lines[2]["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
