"""Benchmarks ligeros de rendimiento para `loto.intel` (FTS5) y `loto.graph` (choke-points y simulate_node_removal)."""
from __future__ import annotations

import pathlib
import tempfile
import time
import unittest
from typing import Any

from loto.graph import _compute_metrics_and_choke_points
from loto.graph_export import simulate_node_removal
from loto.intel import IntelStore, ingest_kev, lookup_indicator


def _generate_kev_catalog(count: int) -> dict[str, Any]:
    return {
        "title": "Synthetic KEV Benchmark",
        "catalogVersion": "2026.12.26",
        "vulnerabilities": [
            {
                "cveID": f"CVE-2026-{i:05d}",
                "vendorProject": f"vendor-{i % 25}",
                "product": f"product-{i % 50}",
                "vulnerabilityName": f"Synthetic vulnerability {i} remote code execution",
                "dateAdded": "2026-01-15",
                "shortDescription": f"Benchmark entry {i} affecting service-{i % 100} via network parser.",
                "requiredAction": "Apply vendor patch immediately.",
                "dueDate": "2026-02-15",
                "knownRansomwareCampaignUse": "Known" if i % 7 == 0 else "Unknown",
            }
            for i in range(1, count + 1)
        ],
    }


def _generate_synthetic_graph(num_layers: int, width: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    for layer in range(num_layers):
        for col in range(width):
            nid = f"n_{layer}_{col}"
            nodes.append({"id": nid, "label": nid, "type": "asset" if layer == 0 else "finding", "severity": "high"})
            if layer > 0:
                prev_same = f"n_{layer - 1}_{col}"
                edges.append({"from": prev_same, "to": nid, "relationship": "reaches"})
                prev_next = f"n_{layer - 1}_{(col + 1) % width}"
                edges.append({"from": prev_next, "to": nid, "relationship": "pivots_to"})
    return nodes, edges


class TestPerformanceBenchmarks(unittest.TestCase):
    def test_intel_bulk_ingest_and_fts5_search_benchmark(self) -> None:
        record_count = 2000
        catalog = _generate_kev_catalog(record_count)
        with tempfile.TemporaryDirectory() as tmp:
            db_path = pathlib.Path(tmp) / "bench_intel.sqlite"
            cat_path = pathlib.Path(tmp) / "kev.json"
            import json

            cat_path.write_text(json.dumps(catalog), encoding="utf-8")

            t0 = time.perf_counter()
            with IntelStore(db_path) as store:
                ingest_result = ingest_kev(store, cat_path)
                t_ingest = time.perf_counter() - t0

                t1 = time.perf_counter()
                lookup_res = lookup_indicator(store, "CVE-2026-01500", limit=10)
                t_lookup_exact = time.perf_counter() - t1

                t2 = time.perf_counter()
                fts_res = lookup_indicator(store, "service-42", limit=20)
                t_lookup_fts = time.perf_counter() - t2

            self.assertEqual(ingest_result.get("added", 0) + ingest_result.get("updated", 0), record_count)
            self.assertIsInstance(lookup_res, dict)
            self.assertIsInstance(fts_res, dict)
            # Generous upper bounds to catch catastrophic O(N^2) regressions while staying stable across CI runners.
            self.assertLess(t_ingest, 30.0)
            self.assertLess(t_lookup_exact, 5.0)
            self.assertLess(t_lookup_fts, 5.0)

    def test_graph_choke_points_and_node_removal_benchmark(self) -> None:
        nodes, edges = _generate_synthetic_graph(num_layers=12, width=10)
        graph: dict[str, Any] = {"nodes": nodes, "edges": edges}

        t0 = time.perf_counter()
        metrics = _compute_metrics_and_choke_points(nodes, edges)
        t_choke = time.perf_counter() - t0

        t1 = time.perf_counter()
        sim = simulate_node_removal(graph, ["n_5_0", "n_5_1", "n_5_2"])
        t_sim = time.perf_counter() - t1

        self.assertIsInstance(metrics, list)
        self.assertGreater(sim["broken_paths"], 0)
        self.assertLess(t_choke, 15.0)
        self.assertLess(t_sim, 15.0)


if __name__ == "__main__":
    unittest.main()
