"""Regression coverage for version compatibility, local tools and imports."""
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from urllib import error, parse, request
import threading

import duckbay as d

ROOT = Path(__file__).resolve().parents[1]


class LocalToolsTests(unittest.TestCase):
    def test_legacy_report_unchanged(self):
        previous = ROOT / "tests/legacy-v020-report.json"
        report = d.load_json_file(previous)
        self.assertEqual(report["schema"], "0.2.0")
        self.assertTrue(d.verify_report(report))
        report["product"] += " changed"
        self.assertFalse(d.verify_report(report))

    def test_duplicate_and_nonfinite_json_rejected(self):
        for text in ('{"product":"a","product":"b"}', '{"x": {"y":1,"y":2}}',
                     '{"price":NaN}', '{"price":Infinity}', '{"price":-Infinity}'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                d.strict_json(text)

    def test_json_input_rejects_unknown_fields_and_nonstrings(self):
        for data in ([], {"product": "demo", "private_identifier":"test"},
                     {"product":123}, {"product":"demo", "price":4}):
            with self.subTest(data=data), self.assertRaises(ValueError):
                d.report_from_input(data)

    def test_cli_create_and_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/"report.json"
            result = subprocess.run([sys.executable, str(ROOT/"duckbay.py"),
                                     "create-report", str(ROOT/"EXAMPLE-INPUT.json")],
                                     check=True, capture_output=True)
            p.write_bytes(result.stdout)
            self.assertTrue(d.verify_report(d.load_json_file(p)))
            self.assertEqual(d.load_json_file(p)["schema"], d.VERSION)
            result = subprocess.run([sys.executable, str(ROOT/"duckbay.py"),
                                     "verify-report", str(p)], capture_output=True)
            self.assertEqual(result.returncode, 0)

    def test_bounded_input_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/"large.json"
            p.write_bytes(b" " * (d.MAX_BODY + 1))
            with self.assertRaises(ValueError):
                d.load_json_file(p)

    def test_fingerprint_no_path_or_content_and_integrity(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/"private-local-name.txt"
            content = b"Authorised synthetic evidence"
            p.write_bytes(content)
            metadata = d.evidence_fingerprint(p)
            self.assertEqual(metadata["sha256"], hashlib.sha256(content).hexdigest())
            self.assertEqual(metadata["size_bytes"], len(content))
            self.assertNotIn(p.name, json.dumps(metadata))
            self.assertNotIn(content.decode(), json.dumps(metadata))
            self.assertTrue(d.check_evidence(p, metadata["sha256"].upper()))
            p.write_bytes(content + b"!")
            self.assertFalse(d.check_evidence(p, metadata["sha256"]))
            with self.assertRaises(ValueError):
                d.check_evidence(p, "invalid")

    def test_fingerprint_size_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/"large"
            # A sparse synthetic file; never allocate the full 100 MB in memory.
            with p.open("wb") as f:
                f.truncate(d.MAX_EVIDENCE_BYTES + 1)
            with self.assertRaises(ValueError):
                d.evidence_fingerprint(p)

    def test_fingerprint_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/"evidence.txt"
            p.write_bytes(b"fixture")
            cmd = [sys.executable, str(ROOT/"duckbay.py")]
            meta = json.loads(subprocess.check_output(cmd+["fingerprint", str(p)]))
            self.assertEqual(subprocess.run(cmd+["verify-evidence", str(p), meta["sha256"]],
                                            capture_output=True).returncode, 0)
            p.write_bytes(b"changed")
            self.assertNotEqual(subprocess.run(cmd+["verify-evidence", str(p), meta["sha256"]],
                                               capture_output=True).returncode, 0)

    def test_current_public_safety_record_fixture(self):
        data = d.load_json_file(ROOT/"examples/uk-safety-record-2026.json")
        report = d.report_from_input(data)
        self.assertTrue(d.verify_report(report))
        self.assertEqual(report["product"], "4 Gang Extension Lead")
        self.assertEqual(report["observed_date"], "2026-12-25")
        self.assertEqual(report["status_user_assigned"], "Independently corroborated")
        self.assertEqual(report["prices"]["sample_count"], 0)
        self.assertTrue(report["sources_user_supplied"][0].startswith("https://www.gov.uk/"))


class FormValidationTests(unittest.TestCase):
    def test_unknown_form_field_rejected(self):
        with d.Server(("127.0.0.1", 0)) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                req = request.Request(
                    f"http://127.0.0.1:{server.server_port}/analyze",
                    data=parse.urlencode({"csrf":server.csrf, "product":"demo",
                                          "unknown":"test"}).encode())
                with self.assertRaises(error.HTTPError) as exc:
                    request.urlopen(req, timeout=3)
                self.assertEqual(exc.exception.code, 400)
            finally:
                server.shutdown()
                thread.join()
