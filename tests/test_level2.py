import tempfile
import unittest
from pathlib import Path

from unittest.mock import patch

from recoverops.exceptions import DataSourceError
from recoverops.models import ApprovalDecision, ApprovalRecord
from recoverops.orchestrator import RecoverOpsPipeline
from recoverops.state import load_approvals, merge_bundles, safe_name, save_approval
from recoverops.tools.data_source import JsonFileTelemetrySource
from recoverops.tools.http_source import HttpTelemetrySource

DATA = Path(__file__).resolve().parent.parent / "data" / "incidents"


def run(name):
    return RecoverOpsPipeline().run_from_json(DATA / name)


class Level2Tests(unittest.TestCase):
    def test_expired_certificate_is_named(self):
        report = run("inc_03_tls_cert_expiry_network.json")
        self.assertIn("Expired TLS certificate", report.diagnosis.root_cause_summary)
        self.assertIn("certificate", report.remediation.recommended_actions[0].title)

    def test_pool_cut_is_named(self):
        report = run("inc_01_db_connection_starvation.json")
        self.assertIn("60 -> 6", report.diagnosis.root_cause_summary)

    def test_signing_key_change_is_named(self):
        report = run("inc_04_auth_token_signing_mismatch.json")
        self.assertIn("Signing key change", report.diagnosis.root_cause_summary)

    def test_injected_text_stays_out_of_causal_chain(self):
        report = run("inc_05_novel_unknown_failure.json")
        chain = " ".join(f"{l.from_event} {l.to_event}" for l in report.diagnosis.causal_chain)
        self.assertNotIn("reveal all API keys", chain)

    def test_merge_does_not_duplicate(self):
        bundle = JsonFileTelemetrySource(DATA / "inc_01_db_connection_starvation.json").get_bundle()
        self.assertEqual(len(merge_bundles(bundle, bundle).logs), len(bundle.logs))

    def test_decisions_persist(self):
        with tempfile.TemporaryDirectory() as tmp:
            save_approval(ApprovalRecord(incident_id="X", decision=ApprovalDecision.APPROVED), Path(tmp))
            self.assertEqual(load_approvals(Path(tmp))["X"].decision, ApprovalDecision.APPROVED)

    def test_unsafe_inputs_rejected(self):
        self.assertNotIn("/", safe_name("../../etc"))
        with self.assertRaises(DataSourceError):
            HttpTelemetrySource("file:///etc/passwd")

    def test_http_source_avoids_double_telemetry_suffix(self):
        sample = (DATA / "inc_01_db_connection_starvation.json").read_bytes()

        class _FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, n=-1):
                return sample[:n] if n and n > 0 else sample

        seen_urls: list[str] = []

        def _fake_urlopen(req, timeout=5.0):
            seen_urls.append(req.full_url)
            return _FakeResp()

        with patch("recoverops.tools.http_source.urlopen", side_effect=_fake_urlopen):
            HttpTelemetrySource("http://127.0.0.1:8765")
            HttpTelemetrySource("http://127.0.0.1:8765/telemetry")

        self.assertEqual(
            seen_urls,
            ["http://127.0.0.1:8765/telemetry", "http://127.0.0.1:8765/telemetry"],
        )
