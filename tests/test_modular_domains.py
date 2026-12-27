"""Pruebas unittest que verifican las fachadas modulares por dominio y su compatibilidad."""
from __future__ import annotations

import unittest

from loto import exports, import_parsers, intel, modern_parsers
from loto.cli_domains import (
    describe_parser,
    generate_completion,
    LocalLLMClient,
    backup_directory,
    restore_backup,
    save_resume_state,
    write_project_inventory,
)
from loto.exporters import dashboard, diffing, documents
from loto.intel_domains import ingest, lookup, store
from loto.parsers_domains import cloud_ai, network_vuln


class TestModularDomains(unittest.TestCase):
    def test_exporters_domain_facades(self) -> None:
        self.assertIs(dashboard.dashboard_dual, exports.dashboard_dual)
        self.assertIs(dashboard.serve_dashboard, exports.serve_dashboard)
        self.assertIs(documents.export_markdown, exports.export_markdown)
        self.assertIs(documents.export_pdf, exports.export_pdf)
        self.assertIs(documents.export_docx, exports.export_docx)
        self.assertTrue(callable(documents.export_pdf_unicode))
        self.assertIs(diffing.diff_assessments, exports.diff_assessments)

    def test_intel_domain_facades(self) -> None:
        self.assertIs(store.IntelStore, intel.IntelStore)
        self.assertIs(store.has_fts5, intel.has_fts5)
        self.assertIs(ingest.ingest_kev, intel.ingest_kev)
        self.assertIs(ingest.ingest_nvd, intel.ingest_nvd)
        self.assertIs(ingest.ingest_stix, intel.ingest_stix)
        self.assertIs(lookup.lookup_indicator, intel.lookup_indicator)
        self.assertIs(lookup.enrich_assessment, intel.enrich_assessment)

    def test_parsers_domain_facades(self) -> None:
        self.assertIs(network_vuln.ImportParserError, import_parsers.ImportParserError)
        self.assertIs(network_vuln.cvss_v31_base_score, import_parsers.cvss_v31_base_score)
        self.assertIs(cloud_ai.parse_osv_scanner_json, modern_parsers.parse_osv_scanner_json)
        self.assertIs(cloud_ai.parse_terraform_plan_json, modern_parsers.parse_terraform_plan_json)
        self.assertIs(cloud_ai.parse_llm_redteam_report, modern_parsers.parse_llm_redteam_report)

    def test_cli_domain_facades(self) -> None:
        for fn in (
            describe_parser,
            generate_completion,
            LocalLLMClient,
            backup_directory,
            restore_backup,
            save_resume_state,
            write_project_inventory,
        ):
            self.assertTrue(callable(fn))


if __name__ == "__main__":
    unittest.main()
