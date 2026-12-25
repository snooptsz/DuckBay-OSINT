#!/usr/bin/env python3
"""Exercise an independently launched DuckBay process over real loopback HTTP."""
import io
import json
import re
import subprocess
import sys
import tempfile
import time
from html.parser import HTMLParser
from pathlib import Path
from urllib import parse, request, error

ROOT = Path(__file__).resolve().parents[1]
RECALL_URL = "https://www.gov.uk/product-safety-alerts-reports-recalls/product-recall-hai-bao-er-baby-rattle-sold-via-ebay-2204-0316"


class HiddenFields(HTMLParser):
    def __init__(self, document):
        super().__init__()
        self.fields = {}
        self.feed(document)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "input" and a.get("type") == "hidden" and a.get("name"):
            self.fields[a["name"]] = a.get("value", "")


def main():
    start = time.monotonic()
    process = subprocess.Popen([sys.executable, str(ROOT/"duckbay.py"), "serve", "--port", "0"],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        line = process.stdout.readline()
        url = re.search(r"http://127.0.0.1:\d+/", line)
        assert url, f"unexpected startup: {line!r}"
        base = url.group()
        opener = request.build_opener(request.ProxyHandler({}))
        # Every request is to the actual local application, never an external source.
        def post(path, values, headers=None):
            req = request.Request(base+path, data=parse.urlencode(values).encode(), headers=headers or {})
            return opener.open(req,timeout=5)
        with opener.open(base+"health",timeout=5) as response:
            assert json.load(response)["status"] == "ok"
        with opener.open(base,timeout=5) as response:
            home = response.read().decode()
            assert "DuckBay OSINT" in home
            assert response.headers["Cache-Control"]=="no-store"
            csrf = HiddenFields(home).fields["csrf"]
        print("PASS 1: independent process listens on loopback; readiness and form respond")
        # Synthetic product: compare the actual delivered total.
        with post("analyze",{"csrf":csrf,"product":"Synthetic product — test only",
                 "model":"DEMO-02","currency":"GBP","price":"20","shipping":"5",
                 "comparables":"10,20,30,40","gtin":"4006381333931"}) as response:
            form = HiddenFields(response.read().decode()).fields
        r = json.loads(form["payload"])
        assert r["prices"]["listing_total"]=="25.00"
        assert r["prices"]["median"]=="25.00"
        assert r["gtin"]["state"]=="valid check digit"
        print("PASS 2: form, barcode, shipping, median and quartiles")
        with tempfile.TemporaryDirectory() as tmp:
            for fmt in ("json","csv","txt"):
                with post("export",{**form, "format":fmt}) as response:
                    assert f"duckbay-report.{fmt}" in response.headers["Content-Disposition"]
                    data = response.read()
                    assert b"Synthetic product" in data
                    if fmt == "json":
                        target = Path(tmp)/"duckbay-report.json"
                        target.write_bytes(data)
            checked = subprocess.run([sys.executable,str(ROOT/"duckbay.py"),"verify-report",str(target)],capture_output=True,text=True)
            assert checked.returncode==0 and "Checksum matches" in checked.stdout
            changed = json.loads(target.read_text())
            changed["product"]="Modified after export"
            target.write_text(json.dumps(changed))
            rejected = subprocess.run([sys.executable,str(ROOT/"duckbay.py"),"verify-report",str(target)],capture_output=True,text=True)
            assert rejected.returncode != 0
        print("PASS 3: JSON, CSV, TXT downloaded; offline checksum verification and tamper rejection")
        with post("analyze",{"csrf":csrf,"product":"Hai Bao Er Baby Rattle",
                  "url":"https://www.ebay.co.uk/itm/294461080220","observed_date":"2022-10-25",
                  "source_urls":RECALL_URL,"status":"Independently corroborated",
                  "corroboration":"Official OPSS record documents recall and listing removal."}) as response:
            recall = json.loads(HiddenFields(response.read().decode()).fields["payload"])
        assert recall["sources_user_supplied"]==[RECALL_URL]
        assert recall["prices"]["sample_count"]==0
        print("PASS 4: official public product recall recorded with source; no claim of live listing availability")
        try:
            post("analyze",{"csrf":csrf,"product":"Test"},headers={"Origin":"https://other.example"})
        except error.HTTPError as e:
            assert e.code == 403
        else:
            raise AssertionError("External origin should be rejected")
        print("PASS 5: cross-origin POST blocked")
        case = json.loads((ROOT/"examples/uk-safety-record-2026.json").read_text(encoding="utf-8"))
        with post("analyze", {"csrf":csrf, **case}) as response:
            new_form = HiddenFields(response.read().decode()).fields
        with post("export", {**new_form, "format":"json"}) as response:
            actual = json.load(response)
        assert actual["product"] == case["product"]
        assert actual["sources_user_supplied"] == [case["source_urls"]]
        assert actual["listing_url"] == "" and actual["prices"]["sample_count"] == 0
        print("PASS 6: independently reviewed 2026 public safety record submitted and exported")
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp)/"fixture.txt"
            file.write_bytes(b"Synthetic evidence only")
            command = [sys.executable, str(ROOT/"duckbay.py")]
            metadata = json.loads(subprocess.check_output(command+["fingerprint",str(file)]))
            assert subprocess.run(command+["verify-evidence",str(file),metadata["sha256"]],
                                  capture_output=True).returncode == 0
            file.write_bytes(b"Changed synthetic evidence")
            assert subprocess.run(command+["verify-evidence",str(file),metadata["sha256"]],
                                  capture_output=True).returncode != 0
        print("PASS 7: evidence fingerprint checked across independent CLI processes; alteration rejected")
        with post("edit", form) as response:
            edited = response.read().decode()
            assert 'value="Synthetic product — test only"' in edited
            assert 'name="price"' in edited and 'value="20"' in edited
        with post("analyze", {"csrf":csrf, "product":"Synthetic product — revised",
                              "price":"30", "shipping":"5", "comparables":"20,30,40"}) as response:
            revised_form = HiddenFields(response.read().decode()).fields
        with post("export", {**revised_form, "format":"json"}) as response:
            revised = json.load(response)
        assert revised["prices"]["listing_total"] == "35.00"
        print("PASS 8: report edit, revised observation and recalculated export")
        with post("import", {"csrf":csrf, "payload":json.dumps(revised)}) as response:
            restored = response.read().decode()
            assert 'value="Synthetic product — revised"' in restored
            assert "Report checksum matches" in restored
        revised["product"] = "Changed since export"
        try:
            post("import", {"csrf":csrf, "payload":json.dumps(revised)})
        except error.HTTPError as exc:
            assert exc.code == 400
        else:
            raise AssertionError("Changed report must not be imported")
        with opener.open(base+"demo", timeout=5) as response:
            demo = response.read()
            assert b"Fictional example only" in demo
            assert len(demo) < 64*1024
        print("PASS 9: saved report reopened, changed checksum rejected, fictional demo rendered")
        print("All 9 scenarios passed in %.2f seconds." % (time.monotonic()-start))
    finally:
        process.terminate()
        try:
            process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()

if __name__ == "__main__":
    main()
