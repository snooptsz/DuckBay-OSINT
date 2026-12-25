import csv
import io
import json
import re
import tempfile
import threading
import unittest
from pathlib import Path
from urllib import request, parse, error

import duckbay as d


class CoreTests(unittest.TestCase):
    def test_canonical_url_tracking_removed(self):
        self.assertEqual(d.canonical_listing("https://www.ebay.co.uk/itm/widget/123456789012?trk=x#fragment"),
                         "https://www.ebay.co.uk/itm/123456789012")

    def test_url_rejects_non_listing_and_deceptive_hosts(self):
        for value in ("http://ebay.com/itm/123456789012", "https://ebay.com.evil.com/itm/123456789012",
                      "https://ebay.com@evil.com/itm/123456789012", "https://ebay.com/usr/someone",
                      "https://127.0.0.1/itm/123456789012", "https://ebay.com:999/itm/123456789012",
                      "https://ebay.com/itm/not-a-number"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                d.canonical_listing(value)

    def test_gtin(self):
        self.assertEqual(d.gtin_check("4006381333931")["state"], "valid check digit")
        self.assertEqual(d.gtin_check("4006381333932")["state"], "invalid check digit")
        self.assertEqual(d.gtin_check("not-a-barcode")["state"], "invalid format")

    def test_prices(self):
        s = d.price_summary("20.00", "12.00, 20.00, 28.00")
        self.assertEqual(s["median"], "20.00")
        self.assertEqual(s["mean"], "20.00")
        self.assertEqual(s["difference_from_median_percent"], "0.0")
        self.assertEqual(s["sample_count"], 3)

    def test_shipping_and_quartiles(self):
        s = d.price_summary("20", "10,20,30,40", "5")
        self.assertEqual(s["listing_total"], "25.00")
        self.assertEqual(s["median"], "25.00")
        self.assertEqual(s["difference_from_median_percent"], "0.0")
        self.assertEqual(s["q1"], "17.50")
        self.assertEqual(s["q3"], "32.50")
        self.assertEqual(s["iqr"], "15.00")
        with self.assertRaises(ValueError):
            d.price_summary("", "10,20", "5")

    def test_empty_prices_and_zero_median(self):
        self.assertEqual(d.price_summary("", "")["sample_count"], 0)
        self.assertNotIn("difference_from_median_percent", d.price_summary("1.00", "0,0"))

    def test_invalid_prices(self):
        for value in ("nan", "-1", "1e9", "12.345", "=1+1"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                d.price_summary(value, "")

    def test_requires_scope(self):
        with self.assertRaises(ValueError):
            d.make_report({})

    def test_source_validation_and_corroboration(self):
        with self.assertRaises(ValueError):
            d.make_report({"product":"drill", "source_urls":"javascript:alert(1)"})
        with self.assertRaises(ValueError):
            d.make_report({"product":"drill", "status":"Independently corroborated"})
        r = d.make_report({"product":"drill", "status":"Independently corroborated",
            "source_urls":"https://www.gov.uk/example", "corroboration":"Public model documentation."})
        self.assertEqual(r["sources_user_supplied"], ["https://www.gov.uk/example"])
        for unsafe in ("https://127.0.0.1/file", "https://foo.local/a", "https://example.org/a b"):
            with self.subTest(unsafe=unsafe), self.assertRaises(ValueError):
                d.source_list(unsafe)

    def test_report_digest_and_text(self):
        r = d.make_report({"product":"Synthetic drill"})
        self.assertTrue(d.verify_report(r))
        self.assertIn("does not certify",d.report_text(r))
        r["product"] = "Different"
        self.assertFalse(d.verify_report(r))

    def test_observed_date_and_regional_links(self):
        r = d.make_report({"product":"Drill","url":"https://www.ebay.de/itm/123456789012",
                           "observed_date":"2025-10-01","marketplace":"ebay.ca"})
        self.assertEqual(r["marketplace"],"ebay.de")
        self.assertEqual(r["observed_date"],"2025-10-01")
        self.assertTrue(any("ebay.de/sch" in url for _,url,_ in d.lookup_links(r)))
        self.assertTrue(any("LH_Sold=1" in url for _,url,_ in d.lookup_links(r)))
        for invalid in ("2025-02-30", "2025/01/01", "20250102"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                d.make_report({"product":"Drill","observed_date":invalid})

    def test_strict_bind(self):
        with self.assertRaises(ValueError):
            d.Server(("0.0.0.0", 0))

    def test_no_scoring_or_network(self):
        r = d.make_report({"product":"Example drill", "price":"10", "comparables":"20,30", "currency":"GBP"})
        self.assertIn("No source was fetched or verified by DuckBay.", r["limitations"])
        self.assertNotIn("fraud_score", r)

    def test_lookup_links_encode_product(self):
        r = d.make_report({"product":"A & B", "model":"Example"})
        self.assertIn("A+%26+B+Example", d.lookup_links(r)[0][1])

    def test_csv_formula_injection(self):
        r = d.make_report({"product":"=SUM(1,2)"})
        cells = list(csv.reader(io.StringIO(d.report_csv(r))))
        self.assertEqual(dict(c for c in cells[1:])["product"], "'=SUM(1,2)")

    def test_html_escaping(self):
        r = d.make_report({"product":"<script>alert(1)</script>"})
        page = d.report_page("token", r).decode()
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertNotIn("<script>", page)

    def test_jpeg_metadata_presence_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "synthetic.jpg"
            p.write_bytes(b"\xff\xd8\xff\xe1\x00\x08Exif\x00\x00\xff\xd9")
            result = d.image_privacy(p)
            self.assertEqual(result["format"], "JPEG")
            self.assertEqual(result["metadata_containers_detected"], ["APP1 (possible EXIF/XMP)"])
            self.assertNotIn("metadata_values", result)

    def test_truncated_image_segment(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bad.jpg"
            p.write_bytes(b"\xff\xd8\xff\xe1\x00\xffbad")
            with self.assertRaises(ValueError):
                d.image_privacy(p)

    def test_png_metadata_presence_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "synthetic.png"
            # Synthetic container fixture, not a real decoded image.
            p.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x01tEXtx\x00\x00\x00\x00"
                          b"\x00\x00\x00\x00IEND\x00\x00\x00\x00")
            result = d.image_privacy(p)
            self.assertEqual(result["metadata_containers_detected"], ["tEXt"])

    def test_image_rejects_non_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bad.txt"
            p.write_bytes(b"not an image")
            with self.assertRaises(ValueError):
                d.image_privacy(p)


class HttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = d.Server(("127.0.0.1", 0))
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def post(self, path, data, headers=None):
        req = request.Request(self.base+path, data=parse.urlencode(data).encode(), headers=headers or {})
        return request.urlopen(req, timeout=3)

    def test_homepage_headers_and_form(self):
        with request.urlopen(self.base, timeout=3) as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(response.headers["X-Frame-Options"],"DENY")
            self.assertEqual(response.headers["Cache-Control"],"no-store")
            self.assertIn("DuckBay OSINT", response.read().decode())

    def test_actual_form_and_json_csv_exports(self):
        with self.post("/analyze", {"csrf":self.server.csrf, "product":"Synthetic drill",
                   "model":"TEST-01", "url":"https://www.ebay.co.uk/itm/123456789012?tracking=1",
                   "price":"12", "comparables":"10,14", "currency":"GBP"}) as result:
            content = result.read().decode()
            self.assertEqual(result.status,200)
            self.assertIn("Synthetic drill",content)
            self.assertIn("GBP 12.00",content)
            payload = re.search(r'name="payload" value="([^"]+)"',content).group(1)
            payload = d.html.unescape(payload)
            signature = re.search(r'name="signature" value="([^"]+)"',content).group(1)
            report = json.loads(payload)
            self.assertEqual(report["listing_url"], "https://www.ebay.co.uk/itm/123456789012")
            self.assertTrue(d.verify_report(report))
        for fmt in ("json","csv","txt"):
            with self.post("/export", {"csrf":self.server.csrf,"payload":payload,"signature":signature,"format":fmt}) as response:
                self.assertIn(f"duckbay-report.{fmt}",response.headers["Content-Disposition"])
                self.assertIn("Synthetic drill",response.read().decode())
        # A recomputed digest alone does not authenticate a browser export.
        report["product"] = "Modified"
        report["sha256"] = d.report_digest(report)
        with self.assertRaises(error.HTTPError) as ctx:
            self.post("/export",{"csrf":self.server.csrf,"payload":d.report_json(report),"signature":signature,"format":"json"})
        self.assertEqual(ctx.exception.code,400)

    def test_public_product_recall_fixture(self):
        # Source: OPSS recall 2204-0316, published 25 October 2022.
        # Official public archived item number; no eBay page is fetched.
        url = "https://www.gov.uk/product-safety-alerts-reports-recalls/product-recall-hai-bao-er-baby-rattle-sold-via-ebay-2204-0316"
        with self.post("/analyze",{"csrf":self.server.csrf,"product":"Hai Bao Er Baby Rattle",
                  "url":"https://www.ebay.co.uk/itm/294461080220","observed_date":"2022-10-25",
                  "source_urls":url,"status":"Independently corroborated",
                  "corroboration":"Official OPSS record documents a product recall and removal of the listing."}) as response:
            content = response.read().decode()
            payload = d.html.unescape(re.search(r'name="payload" value="([^"]+)"',content).group(1))
            r = json.loads(payload)
            self.assertEqual(r["sources_user_supplied"], [url])
            self.assertEqual(r["listing_url"],"https://www.ebay.co.uk/itm/294461080220")
            self.assertEqual(r["prices"]["sample_count"],0)
            self.assertTrue(d.verify_report(r))

    def test_health(self):
        with request.urlopen(self.base+"/health",timeout=3) as response:
            self.assertEqual(json.loads(response.read()),{"status":"ok","version":d.VERSION,"mode":"local-only"})

    def test_invalid_origin_and_cross_site(self):
        for header in ({"Origin":"https://external.example"}, {"Sec-Fetch-Site":"cross-site"}):
            with self.subTest(header=header), self.assertRaises(error.HTTPError) as ctx:
                self.post("/analyze",{"csrf":self.server.csrf,"product":"test"},header)
            self.assertEqual(ctx.exception.code,403)

    def test_nonascii_token_and_duplicate_field(self):
        with self.assertRaises(error.HTTPError) as ctx:
            self.post("/analyze",{"csrf":"🦆","product":"Test"})
        self.assertEqual(ctx.exception.code,403)
        body = parse.urlencode([("csrf",self.server.csrf),("product","a"),("product","b")]).encode()
        with self.assertRaises(error.HTTPError) as ctx:
            request.urlopen(request.Request(self.base+"/analyze",data=body),timeout=3)
        self.assertEqual(ctx.exception.code,400)

    def test_csrf_rejection(self):
        with self.assertRaises(error.HTTPError) as ctx:
            self.post("/analyze",{"product":"Test","csrf":"wrong"})
        self.assertEqual(ctx.exception.code,403)

    def test_bad_host_rejected(self):
        req = request.Request(self.base,headers={"Host":"untrusted.example"})
        with self.assertRaises(error.HTTPError) as ctx:
            request.urlopen(req,timeout=3)
        self.assertEqual(ctx.exception.code,403)

    def test_oversized_post_rejected(self):
        with self.assertRaises(error.HTTPError) as ctx:
            self.post("/analyze",{"csrf":self.server.csrf,"product":"x"*(d.MAX_BODY+1000)})
        self.assertEqual(ctx.exception.code,413)

    def test_invalid_listing_returns_error(self):
        with self.assertRaises(error.HTTPError) as ctx:
            self.post("/analyze",{"csrf":self.server.csrf,"url":"https://evil.com/itm/123456789012"})
        self.assertEqual(ctx.exception.code,400)
        self.assertIn("direct HTTPS eBay item link",ctx.exception.read().decode())

    def test_nonexistent_route(self):
        with self.assertRaises(error.HTTPError) as ctx:
            request.urlopen(self.base+"/not-real",timeout=3)
        self.assertEqual(ctx.exception.code,404)


if __name__ == "__main__":
    unittest.main()
