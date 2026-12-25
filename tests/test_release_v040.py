"""Round-trip, privacy and validation regressions for the lightweight workspace."""
import html
import json
import re
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from urllib import error, parse, request

import duckbay as d

ROOT = Path(__file__).resolve().parents[1]


def field_value(document, name):
    match = re.search(r'<input[^>]*name="' + re.escape(name) + r'"[^>]*value="([^"]*)"', document)
    if not match:
        raise AssertionError("Missing field: " + name)
    return html.unescape(match.group(1))


class RoundTripTests(unittest.TestCase):
    def test_legacy_v020_and_v030_reopen(self):
        for filename, schema in (("legacy-v020-report.json", "0.2.0"),
                                 ("legacy-v030-report.json", "0.3.0")):
            with self.subTest(schema=schema):
                original = d.load_json_file(ROOT/"tests"/filename)
                self.assertEqual(original["schema"], schema)
                self.assertTrue(d.verify_report(original))
                rebuilt = d.report_from_input(d.report_to_input(original))
                self.assertEqual(rebuilt["schema"], d.VERSION)
                self.assertEqual(original["product"], rebuilt["product"])
                self.assertEqual(original["prices"], rebuilt["prices"])
                self.assertTrue(d.verify_report(rebuilt))

    def test_full_roundtrip_preserves_research_fields(self):
        raw = {"product":"Synthetic lamp", "model":"D-01", "url":"https://www.ebay.co.uk/itm/123456789012",
               "marketplace":"ebay.co.uk", "currency":"GBP", "condition":"Used",
               "price":"20", "shipping":"5", "comparables":"10,20,30,40", "gtin":"4006381333931",
               "observed_date":"2026-12-24", "observations":"Sample text",
               "corroboration":"Synthetic source note", "source_urls":"https://www.gov.uk/example",
               "status":"Observed"}
        original = d.make_report(raw)
        restored = d.report_to_input(original)
        rebuilt = d.make_report(restored)
        self.assertEqual({k:v for k,v in original.items() if k not in ("created_utc","sha256")},
                         {k:v for k,v in rebuilt.items() if k not in ("created_utc","sha256")})

    def test_derived_statistics_are_recalculated(self):
        report = d.make_report({"product":"Synthetic lamp", "price":"20", "comparables":"10,20,30"})
        report["prices"]["median"] = "99999"
        report["prices"]["listing_total"] = "99999"
        report["sha256"] = d.report_digest(report)
        rebuilt = d.make_report(d.report_to_input(report))
        self.assertEqual(rebuilt["prices"]["median"], "20.00")
        self.assertEqual(rebuilt["prices"]["listing_total"], "20.00")

    def test_checksum_is_required(self):
        report = d.make_report({"product":"Synthetic lamp"})
        report["product"] = "Modified"
        with self.assertRaises(ValueError):
            d.report_to_input(report)

    def test_checksum_does_not_bypass_input_validation(self):
        for key, invalid in (("currency","ZZZ"), ("product",{"bad":"type"}),
                             ("listing_url","https://example.org/itm/123456789012"),
                             ("sources_user_supplied",["javascript:alert(1)"])):
            with self.subTest(key=key):
                report = d.make_report({"product":"Synthetic lamp"})
                report[key] = invalid
                report["sha256"] = d.report_digest(report)
                with self.assertRaises(ValueError):
                    d.report_to_input(report)

    def test_cli_reopen_current_and_legacy(self):
        for path in (ROOT/"EXAMPLE-REPORT.json", ROOT/"tests/legacy-v030-report.json"):
            result = subprocess.run([sys.executable, str(ROOT/"duckbay.py"), "reopen-report", str(path)],
                                    check=True, capture_output=True)
            values = d.strict_json(result.stdout.decode())
            self.assertEqual(values["product"], d.load_json_file(path)["product"])
            self.assertTrue(d.verify_report(d.report_from_input(values)))


class WorkspaceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = d.Server(("127.0.0.1", 0))
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"
        cls.opener = request.build_opener(request.ProxyHandler({}))

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def post(self, route, data, headers=None):
        req = request.Request(self.base+route, data=parse.urlencode(data).encode(), headers=headers or {})
        return self.opener.open(req, timeout=3)

    def analyze(self):
        with self.post("/analyze", {"csrf": self.server.csrf, "product":"Synthetic & lamp",
                                     "price":"10.50", "shipping":"2", "comparables":"10,15"}) as response:
            document = response.read().decode()
        return {"csrf": self.server.csrf, "payload":field_value(document, "payload"),
                "signature":field_value(document, "signature")}

    def test_edit_preserves_fields_without_storage(self):
        form = self.analyze()
        with self.post("/edit", form) as response:
            doc = response.read().decode()
            self.assertEqual(response.status, 200)
            self.assertEqual(response.headers["Cache-Control"], "no-store")
            self.assertEqual(field_value(doc, "product"), "Synthetic & lamp")
            self.assertEqual(field_value(doc, "price"), "10.50")
            self.assertIn("Review or refine", doc)
        # The home page remains empty: editing has not persisted report data.
        with self.opener.open(self.base, timeout=3) as response:
            self.assertEqual(field_value(response.read().decode(), "product"), "")

    def test_edit_rejects_recomputed_digest_without_server_signature(self):
        form = self.analyze()
        report = json.loads(form["payload"])
        report["product"] = "Tampered"
        report["sha256"] = d.report_digest(report)
        form["payload"] = d.report_json(report)
        with self.assertRaises(error.HTTPError) as exc:
            self.post("/edit", form)
        self.assertEqual(exc.exception.code, 400)

    def test_import_current_report_and_escaped_fields(self):
        report = d.make_report({"product":"<script>unsafe()</script>", "observations":"Synthetic & note",
                                "price":"42.50", "comparables":"30,40"})
        with self.post("/import", {"csrf": self.server.csrf, "payload":d.report_json(report)}) as response:
            doc = response.read().decode()
            self.assertIn("Report checksum matches", doc)
            self.assertEqual(field_value(doc, "product"), report["product"])
            self.assertNotIn("<script>", doc)
            self.assertEqual(field_value(doc, "price"), "42.50")
            self.assertIn("Synthetic &amp; note", doc)

    def test_import_legacy_report(self):
        original = d.load_json_file(ROOT/"tests/legacy-v030-report.json")
        with self.post("/import", {"csrf": self.server.csrf, "payload":d.report_json(original)}) as response:
            self.assertEqual(field_value(response.read().decode(), "product"), original["product"])

    def test_import_rejects_malformed_or_changed_report(self):
        report = d.make_report({"product":"Synthetic lamp"})
        report["product"] = "changed"
        for payload in ("not JSON", '{"x":1,"x":2}', d.report_json(report)):
            with self.subTest(payload=payload[:16]), self.assertRaises(error.HTTPError) as exc:
                self.post("/import", {"csrf":self.server.csrf, "payload":payload})
            self.assertEqual(exc.exception.code, 400)
            self.assertIn("Could not reopen", exc.exception.read().decode())

    def test_import_and_edit_require_origin_and_csrf(self):
        for route, payload in (("/import", {"payload":"{}"}), ("/edit", self.analyze())):
            with self.subTest(route=route):
                with self.assertRaises(error.HTTPError) as exc:
                    self.post(route, {**payload,"csrf":self.server.csrf}, {"Origin":"https://outside.example"})
                self.assertEqual(exc.exception.code, 403)
                with self.assertRaises(error.HTTPError) as exc:
                    self.post(route, {**payload,"csrf":"wrong"})
                self.assertEqual(exc.exception.code, 403)

    def test_demo_is_fictional_and_import_page_available(self):
        with self.opener.open(self.base+"/demo", timeout=3) as response:
            doc = response.read().decode()
            self.assertIn("Fictional example only", doc)
            self.assertIn("fictional", field_value(doc, "product"))
            self.assertEqual(field_value(doc, "url"), "")
        with self.opener.open(self.base+"/import", timeout=3) as response:
            doc = response.read().decode()
            self.assertIn('action="/import"', doc)
            self.assertIn('name="payload"', doc)

    def test_lightweight_pages_no_external_assets(self):
        pages = (d.form_page("token"), d.form_page("token", d.DEMO_INPUT),
                 d.import_page("token"), d.report_page("token", d.make_report(d.DEMO_INPUT)))
        for page in pages:
            self.assertLess(len(page), 64*1024)
            self.assertNotIn(b"<script", page)
            self.assertNotIn(b'<link rel="stylesheet"', page)
            self.assertNotIn(b"<img", page)
            self.assertIn(b"prefers-color-scheme:light", page)
