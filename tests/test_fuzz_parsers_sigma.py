"""Fuzzing y property-based testing para los parsers modernos y el transpilador Sigma.

Usa ``hypothesis`` cuando está instalado; en entornos sin dependencias externas ejecuta
campañas deterministas con semilla fija para garantizar cobertura en CI.
"""
from __future__ import annotations

import random
import string
import unittest
from typing import Any

from loto.modern_parsers import (
    parse_cloudtrail_json,
    parse_k8s_audit_log,
    parse_llm_redteam_report,
    parse_osv_scanner_json,
    parse_terraform_plan_json,
)
from loto.sigma_transpile import TRANSPILE_TARGETS, transpile_sigma

try:
    from hypothesis import given, settings
    from hypothesis import strategies as st

    HAS_HYPOTHESIS = True
except ImportError:  # pragma: no cover - fallback when hypothesis is absent
    HAS_HYPOTHESIS = False


def _rand_str(rng: random.Random, max_len: int = 24) -> str:
    alphabet = string.ascii_letters + string.digits + "_-./:\\\"'|*"
    length = rng.randint(0, max_len)
    return "".join(rng.choice(alphabet) for _ in range(length))


def _rand_value(rng: random.Random, depth: int = 0) -> Any:
    if depth >= 2:
        return rng.choice([None, True, False, rng.randint(-100, 100), _rand_str(rng)])
    kind = rng.randint(0, 5)
    if kind == 0:
        return None
    if kind == 1:
        return rng.choice([True, False])
    if kind == 2:
        return rng.randint(-1000, 1000)
    if kind == 3:
        return _rand_str(rng)
    if kind == 4:
        return [_rand_value(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    return {_rand_str(rng, 10): _rand_value(rng, depth + 1) for _ in range(rng.randint(0, 4))}


class TestFuzzModernParsersAndSigma(unittest.TestCase):
    def _assert_parser_resilient(self, fn: Any, payload: Any) -> None:
        try:
            result = fn(payload)
        except ValueError:
            return
        self.assertIsInstance(result, list)
        for item in result:
            self.assertIsInstance(item, dict)
            self.assertIn("finding_id", item)
            self.assertIn("title", item)
            self.assertIn("severity", item)

    def test_fuzz_osv_scanner_deterministic(self) -> None:
        rng = random.Random(1001)
        for _ in range(60):
            payload = _rand_value(rng)
            self._assert_parser_resilient(parse_osv_scanner_json, payload)
        # Valid envelope with malformed inner entries
        for _ in range(30):
            self._assert_parser_resilient(
                parse_osv_scanner_json,
                {"results": [_rand_value(rng) for _ in range(3)]},
            )

    def test_fuzz_terraform_plan_deterministic(self) -> None:
        rng = random.Random(1002)
        for _ in range(60):
            self._assert_parser_resilient(parse_terraform_plan_json, _rand_value(rng))
        for _ in range(30):
            self._assert_parser_resilient(
                parse_terraform_plan_json,
                {"resource_changes": [_rand_value(rng) for _ in range(3)]},
            )

    def test_fuzz_k8s_audit_deterministic(self) -> None:
        rng = random.Random(1003)
        for _ in range(60):
            self._assert_parser_resilient(parse_k8s_audit_log, _rand_value(rng))
        for _ in range(30):
            self._assert_parser_resilient(
                parse_k8s_audit_log,
                {"items": [_rand_value(rng) for _ in range(3)]},
            )

    def test_fuzz_cloudtrail_deterministic(self) -> None:
        rng = random.Random(1004)
        for _ in range(60):
            self._assert_parser_resilient(parse_cloudtrail_json, _rand_value(rng))
        for _ in range(30):
            self._assert_parser_resilient(
                parse_cloudtrail_json,
                {"Records": [_rand_value(rng) for _ in range(3)]},
            )

    def test_fuzz_garak_and_pyrit_redteam_deterministic(self) -> None:
        rng = random.Random(1005)
        for _ in range(60):
            self._assert_parser_resilient(parse_llm_redteam_report, _rand_value(rng))
        # Garak-like & PyRIT-like shapes with noisy fields
        for _ in range(30):
            garak_like = {
                "probe": _rand_str(rng, 16),
                "detector": _rand_str(rng, 16),
                "passed": rng.randint(0, 10),
                "failed": rng.randint(0, 10),
            }
            pyrit_like = {
                "results": [
                    {
                        "objective": _rand_str(rng, 20),
                        "score": rng.choice([None, 0.0, 0.5, 1.0, "bad"]),
                        "status": _rand_str(rng, 12),
                    }
                ]
            }
            self._assert_parser_resilient(parse_llm_redteam_report, garak_like)
            self._assert_parser_resilient(parse_llm_redteam_report, pyrit_like)

    def test_fuzz_sigma_transpiler_deterministic(self) -> None:
        rng = random.Random(1006)
        modifiers = ["", "|contains", "|startswith", "|endswith", "|re"]
        for _ in range(40):
            field = rng.choice(["CommandLine", "Image", "DestinationIp", "User"])
            mod = rng.choice(modifiers)
            val = _rand_str(rng, 18).replace("\n", " ").replace('"', "")
            sigma_yaml = (
                "title: Fuzz Rule\n"
                "logsource:\n"
                "  category: process_creation\n"
                "detection:\n"
                "  selection:\n"
                f'    {field}{mod}: "{val}"\n'
                "  condition: selection\n"
            )
            for target in TRANSPILE_TARGETS:
                try:
                    out = transpile_sigma(sigma_yaml, target=target)
                except ValueError:
                    continue
                self.assertEqual(out["status"], "transpiled")
                self.assertEqual(out["target"], target)
                self.assertTrue(isinstance(out["query"], str) and len(out["query"]) > 0)

    def test_sigma_transpiler_rejects_unknown_target(self) -> None:
        with self.assertRaises(ValueError):
            transpile_sigma("title: Demo\ndetection:\n  sel:\n    a: b\n  condition: sel\n", target="unknown")


if HAS_HYPOTHESIS:

    class TestHypothesisProperties(unittest.TestCase):
        @given(
            st.recursive(
                st.none() | st.booleans() | st.integers() | st.text(max_size=20),
                lambda children: st.lists(children, max_size=4) | st.dictionaries(st.text(max_size=10), children, max_size=4),
                max_leaves=12,
            )
        )
        @settings(max_examples=40, deadline=None)
        def test_hypothesis_modern_parsers_no_unexpected_exceptions(self, payload: Any) -> None:
            for fn in (
                parse_osv_scanner_json,
                parse_terraform_plan_json,
                parse_k8s_audit_log,
                parse_cloudtrail_json,
                parse_llm_redteam_report,
            ):
                try:
                    res = fn(payload)
                except ValueError:
                    continue
                self.assertIsInstance(res, list)


if __name__ == "__main__":
    unittest.main()
