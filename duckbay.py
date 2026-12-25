#!/usr/bin/env python3
"""DuckBay OSINT — local, product-focused research notebook (stdlib only)."""
from __future__ import annotations

import argparse
import csv
import hashlib
import html
import hmac
import io
import ipaddress
import json
import re
import secrets
import statistics
import struct
import sys
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote_plus, urlsplit

VERSION = "0.4.0"
REPORT_SCHEMAS = frozenset(("0.2.0", "0.3.0", VERSION))
MAX_EVIDENCE_BYTES = 100_000_000
MAX_BODY = 128_000
CURRENCIES = ("GBP", "EUR", "USD", "CAD", "AUD", "JPY")
CONDITIONS = ("Unknown", "New", "Used", "Refurbished", "Parts / not working")
EBAY_DOMAINS = {"ebay.co.uk", "ebay.com", "ebay.de", "ebay.fr", "ebay.it",
                "ebay.es", "ebay.ca", "ebay.com.au", "ebay.ie", "ebay.at",
                "ebay.ch", "ebay.be", "ebay.nl", "ebay.pl"}
MARKETPLACES = tuple(["ebay.co.uk"] + sorted(EBAY_DOMAINS - {"ebay.co.uk"}))
STATUS = ("Not assessed", "Observed", "Independently corroborated", "Contradicted", "Inconclusive")
REFERENCE_LINKS = (
    ("eBay Product Research", "https://www.ebay.co.uk/help/selling/selling-tools/product-research?id=4853", "Market history; account eligibility applies."),
    ("Verified by GS1", "https://www.gs1.org/services/verified-by-gs1", "Check product identifiers."),
    ("UK product safety alerts", "https://www.gov.uk/product-safety-alerts-reports-recalls", "Official safety alerts and recalls."),
    ("EU Safety Gate", "https://ec.europa.eu/safety-gate/", "European non-food product alerts."),
    ("US CPSC recalls", "https://www.cpsc.gov/Recalls", "US consumer product recalls."),
    ("UK vehicle recalls", "https://www.gov.uk/check-vehicle-recall", "Vehicle and accessory safety."),
    ("Australian Product Safety", "https://www.productsafety.gov.au/", "Consumer product safety in Australia."),
    ("Google Lens", "https://lens.google/", "Compare product imagery; consent and privacy matter."),
    ("TinEye", "https://tineye.com/", "Image reuse research; a match is not proof of authenticity."),
    ("Bing Visual Search", "https://www.bing.com/visualsearch", "Compare product photographs."),
    ("Wayback Machine", "https://web.archive.org/", "Historical public pages; incomplete coverage."),
    ("Europeana", "https://www.europeana.eu/", "European cultural heritage catalogues."),
    ("Companies House", "https://find-and-update.company-information.service.gov.uk/", "Verify registered businesses; registration is not endorsement."),
    ("ICOM Red Lists", "https://icom.museum/en/red-lists/", "Identify categories of cultural objects at risk."),
    ("INTERPOL ID-Art", "https://www.interpol.int/en/Crimes/Cultural-heritage-crime/ID-Art-mobile-app", "Check cultural objects against relevant records."),
    ("CITES Checklist", "https://checklist.cites.org/", "Check protected species and categories."),
    ("CITES Trade Database", "https://trade.cites.org/", "Research reported wildlife trade."),
    ("eBay reporting", "https://www.ebay.co.uk/help/account/regulatory/reporting-content-ebay?id=5412", "Report substantiated policy concerns."),
    ("Bellingcat toolkit", "https://github.com/bellingcat/toolkit", "Independent verification resources."),
    ("eBay User Agreement", "https://www.ebay.co.uk/help/policies/member-behaviour-policies/user-agreement?id=4259", "Read the applicable platform rules."),
)
FIELDS = {"product": 160, "model": 100, "gtin": 14, "url": 350,
          "currency": 3, "condition": 40, "price": 24, "shipping": 24,
          "marketplace": 20, "observed_date": 10, "comparables": 600,
          "observations": 1800, "corroboration": 1800, "source_urls": 2000,
          "status": 40}
PLACEHOLDER = {"product": "e.g. cordless drill", "model": "e.g. manufacturer model number",
    "url": "https://www.ebay.co.uk/itm/…", "gtin": "8, 12, 13 or 14 digits",
    "price": "29.99", "shipping": "0.00", "comparables": "19.99, 24.99, 35.00",
    "observations": "Public product claims. No personal data.",
    "corroboration": "What an independent source confirms or contradicts.",
    "source_urls": "https://…\nOne public source per line."}

def esc(value):
    return html.escape(str(value), quote=True)

def canonical_listing(value: str) -> str:
    value = value.strip()
    if not value:
        return ""
    try:
        if any(ch.isspace() or ord(ch) < 32 for ch in value):
            raise ValueError
        parsed = urlsplit(value)
        host = (parsed.hostname or "").lower()
        if host.startswith("www."):
            host = host[4:]
        if parsed.scheme != "https" or host not in EBAY_DOMAINS or parsed.username or parsed.password or parsed.port is not None:
            raise ValueError
        match = re.fullmatch(r"/itm/(?:[^/]+/)?([0-9]{9,15})/?", parsed.path)
        if not match:
            raise ValueError
        return f"https://www.{host}/itm/{match.group(1)}"
    except (ValueError, UnicodeError):
        raise ValueError("Use a direct HTTPS eBay item link (not a profile, redirect or shortened URL).")

def gtin_check(value: str) -> dict:
    raw = value.strip()
    if not raw:
        return {"state": "not provided", "value": ""}
    if not re.fullmatch(r"(?:[0-9]{8}|[0-9]{12}|[0-9]{13}|[0-9]{14})", raw):
        return {"state": "invalid format", "value": raw}
    weighted = sum(int(d) * (3 if i % 2 == 0 else 1) for i, d in enumerate(reversed(raw[:-1])))
    return {"state": "valid check digit" if (10 - weighted % 10) % 10 == int(raw[-1]) else "invalid check digit",
            "value": raw}

def money(value: str) -> Decimal:
    if not re.fullmatch(r"[0-9]{1,8}(?:\.[0-9]{1,2})?", value.strip()):
        raise ValueError("Prices must use digits and at most two decimal places (e.g. 12.99).")
    try:
        return Decimal(value)
    except InvalidOperation:
        raise ValueError("Invalid price.")

def price_summary(price: str, comparable_text: str, shipping: str = "") -> dict:
    values = [money(x.strip()) for x in re.split(r"[,;\n]", comparable_text) if x.strip()]
    if len(values) > 40:
        raise ValueError("At most 40 comparable prices, please.")
    target = money(price) if price.strip() else None
    delivery = money(shipping) if shipping.strip() else None
    if delivery is not None and target is None:
        raise ValueError("Enter a listing price before adding shipping.")
    total = target + (delivery or Decimal(0)) if target is not None else None
    result = {"listing_price": str(target) if target is not None else None,
              "listing_shipping": str(delivery) if delivery is not None else None,
              "listing_total": f"{total:.2f}" if total is not None else None,
              "comparison_basis": "Use same-currency, comparable delivered prices. Unspecified shipping is not included.",
              "sample_count": len(values), "comparables": [str(v) for v in values]}
    if values:
        middle = statistics.median(values)
        result.update(min=str(min(values)), max=str(max(values)), median=f"{middle:.2f}",
                      mean=f"{statistics.mean(values):.2f}")
        if len(values) >= 4:
            q1, _, q3 = statistics.quantiles(values, n=4, method="inclusive")
            result.update(q1=f"{q1:.2f}", q3=f"{q3:.2f}", iqr=f"{q3-q1:.2f}")
        if total is not None and middle:
            result["difference_from_median_percent"] = f"{(total-middle)/middle*100:.1f}"
    return result

def source_list(value: str) -> list[str]:
    output = []
    for line in value.splitlines():
        source = line.strip()
        if not source:
            continue
        try:
            parsed = urlsplit(source)
            if (parsed.scheme != "https" or not parsed.hostname or "." not in parsed.hostname
                or parsed.username or parsed.password or parsed.port is not None
                or len(source) > 400 or any(ch.isspace() or ord(ch) < 32 for ch in source)
                or parsed.hostname.lower().endswith((".local", ".localhost", ".internal"))):
                raise ValueError
            try:
                ipaddress.ip_address(parsed.hostname)
            except ValueError:
                pass
            else:
                raise ValueError
        except (ValueError, UnicodeError):
            raise ValueError("Evidence links must be ordinary HTTPS public source URLs.")
        if source not in output:
            output.append(source)
    if len(output) > 10:
        raise ValueError("At most 10 source URLs.")
    return output

def make_report(data: dict) -> dict:
    cleaned = {}
    for key, maxlen in FIELDS.items():
        value = data.get(key, "")
        if not isinstance(value, str):
            raise ValueError("Unexpected field format.")
        value = value.strip()
        if len(value) > maxlen:
            raise ValueError(f"{key} is too long.")
        cleaned[key] = value
    if not cleaned["product"] and not cleaned["url"]:
        raise ValueError("Enter a product name or direct eBay item URL.")
    currency = cleaned["currency"] or "GBP"
    condition = cleaned["condition"] or "Unknown"
    status = cleaned["status"] or "Not assessed"
    marketplace = cleaned["marketplace"] or "ebay.co.uk"
    if currency not in CURRENCIES or condition not in CONDITIONS or status not in STATUS or marketplace not in MARKETPLACES:
        raise ValueError("Select a valid marketplace, currency, condition and observation status.")
    listing = canonical_listing(cleaned["url"])
    if listing:
        marketplace = urlsplit(listing).hostname.removeprefix("www.")
    observed_date = cleaned["observed_date"]
    if observed_date:
        try:
            if date.fromisoformat(observed_date).isoformat() != observed_date:
                raise ValueError
        except ValueError:
            raise ValueError("Use an observation date in YYYY-MM-DD format.")
    identifier = gtin_check(cleaned["gtin"])
    sources = source_list(cleaned["source_urls"])
    if status == "Independently corroborated" and (not sources or not cleaned["corroboration"]):
        raise ValueError("Corroboration requires an independent source URL and an explanation.")
    report = {"schema": VERSION, "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "scope": "Product research; user-entered observations, not verified automatically.",
            "product": cleaned["product"], "model": cleaned["model"], "listing_url": listing,
            "marketplace": marketplace, "observed_date": observed_date or None,
            "gtin": identifier, "currency": currency, "condition": condition,
            "prices": price_summary(cleaned["price"], cleaned["comparables"], cleaned["shipping"]),
            "status_user_assigned": status, "observations": cleaned["observations"],
            "corroboration": cleaned["corroboration"], "sources_user_supplied": sources,
            "limitations": ["Check digit validity does not establish genuine provenance.",
                            "Comparison prices are a manual sample, not representative market data.",
                            "An unusual price, reused image or missing information is not proof of fraud.",
                            "No source was fetched or verified by DuckBay."]}
    report["sha256"] = report_digest(report)
    return report

def lookup_links(report: dict) -> list[tuple[str,str,str]]:
    query = " ".join(x for x in (report["product"], report["model"], report["gtin"]["value"]) if x).strip()
    links = []
    if query:
        q = quote_plus(query)
        market = report.get("marketplace", "ebay.co.uk")
        if market not in MARKETPLACES:
            market = "ebay.co.uk"
        links.extend([
            ("eBay product search", f"https://www.{market}/sch/i.html?_nkw={q}", "Manual product keyword search."),
            ("eBay sold-item search", f"https://www.{market}/sch/i.html?_nkw={q}&LH_Sold=1&LH_Complete=1", "Open the marketplace and confirm sold/completed filters are applied; availability varies."),
            ("Web search — product", f"https://www.google.com/search?q={q}", "Find manufacturer documentation."),
            ("UK government — product", f"https://www.gov.uk/search/all?keywords={q}", "Find public notices and guidance."),
        ])
    if report["listing_url"]:
        links.insert(0, ("Original listing", report["listing_url"], "Tracking parameters removed; current availability unknown."))
    return links + list(REFERENCE_LINKS)

def report_json(report: dict) -> str:
    return json.dumps(report, ensure_ascii=False, indent=2)

def report_digest(report: dict) -> str:
    """Unkeyed digest for detecting accidental changes, not a signature."""
    body = {k: v for k, v in report.items() if k != "sha256"}
    packed = json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(packed.encode("utf-8")).hexdigest()

def verify_report(report: dict) -> bool:
    try:
        expected = report.get("sha256", "")
        return (report.get("schema") in REPORT_SCHEMAS and isinstance(expected, str)
                and bool(re.fullmatch(r"[a-f0-9]{64}", expected))
                and secrets.compare_digest(expected, report_digest(report)))
    except (AttributeError, TypeError, ValueError, RecursionError):
        return False

def strict_json(text: str):
    """Reject ambiguous duplicate keys and non-finite JSON numbers."""
    def unique_pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("Duplicate JSON key.")
            result[key] = value
        return result

    def reject_constant(_):
        raise ValueError("Non-finite JSON number.")

    return json.loads(text, object_pairs_hook=unique_pairs, parse_constant=reject_constant)


def bounded_file(path: Path, limit: int) -> bytes:
    if not path.is_file():
        raise ValueError("Choose a regular local file.")
    with path.open("rb") as stream:
        content = stream.read(limit + 1)
    if len(content) > limit:
        raise ValueError("File exceeds the size limit.")
    return content


def load_json_file(path: Path):
    return strict_json(bounded_file(path, MAX_BODY).decode("utf-8"))


def report_from_input(data: dict) -> dict:
    """Accept only known, explicitly provided product-research fields."""
    if not isinstance(data, dict) or not data.keys() <= FIELDS.keys():
        raise ValueError("Input must be an object containing only supported research fields.")
    return make_report(data)


def report_to_input(report: dict) -> dict:
    """Reopen a checksummed report as editable, validated user-entered fields.

    Derived statistics, timestamps and integrity digests are never restored as
    authoritative results; the next submission recalculates them.
    """
    if not verify_report(report):
        raise ValueError("Report checksum does not match or schema is unsupported.")
    try:
        prices = report["prices"]
        if not isinstance(prices, dict) or not isinstance(report["gtin"], dict):
            raise TypeError
        samples = prices["comparables"]
        sources = report["sources_user_supplied"]
        if not isinstance(samples, list) or not isinstance(sources, list):
            raise TypeError
        if not all(isinstance(v, str) for v in samples + sources):
            raise TypeError
        values = {
            "product": report["product"], "model": report["model"],
            "url": report["listing_url"], "marketplace": report["marketplace"],
            "observed_date": "" if report["observed_date"] is None else report["observed_date"],
            "gtin": report["gtin"]["value"], "currency": report["currency"],
            "condition": report["condition"],
            "price": "" if prices["listing_price"] is None else prices["listing_price"],
            "shipping": "" if prices["listing_shipping"] is None else prices["listing_shipping"],
            "comparables": ", ".join(samples), "observations": report["observations"],
            "corroboration": report["corroboration"], "source_urls": "\n".join(sources),
            "status": report["status_user_assigned"],
        }
        # Validate through the same bounded form-processing path.
        report_from_input(values)
        return values
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        raise ValueError("Report contains invalid or missing research fields.") from exc


DEMO_INPUT = {
    "product": "Example desk lamp (fictional)", "model": "DEMO-01",
    "currency": "GBP", "condition": "Used", "marketplace": "ebay.co.uk",
    "price": "22.50", "shipping": "4.00", "comparables": "20, 25, 30, 35",
    "observations": "Synthetic demonstration only; no actual listing or source reviewed.",
    "status": "Not assessed",
}


def evidence_fingerprint(path: Path) -> dict:
    """Fingerprint a local file without returning its name, path or contents."""
    if not path.is_file():
        raise ValueError("Choose a regular local evidence file.")
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while block := stream.read(1024 * 1024):
            size += len(block)
            if size > MAX_EVIDENCE_BYTES:
                raise ValueError("Evidence file exceeds 100 MB.")
            digest.update(block)
    return {"sha256": digest.hexdigest(), "size_bytes": size,
            "limitation": "Byte fingerprint only; not proof of origin, date, authenticity or truth."}


def check_evidence(path: Path, expected: str) -> bool:
    if not re.fullmatch(r"[a-fA-F0-9]{64}", expected):
        raise ValueError("Expected SHA-256 must contain 64 hexadecimal characters.")
    return secrets.compare_digest(evidence_fingerprint(path)["sha256"], expected.lower())


def export_token(key: bytes, report: dict) -> str:
    return hmac.new(key, report_digest(report).encode("ascii"), hashlib.sha256).hexdigest()

def safe_cell(value):
    value = str(value)
    if value.lstrip().startswith(("=", "+", "-", "@")) or value.startswith(("\t", "\r", "\n")):
        return "'" + value
    return value

def report_csv(report: dict) -> str:
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(["field", "value"])
    for key, value in report.items():
        if isinstance(value, (dict, list)):
            value = json.dumps(value, ensure_ascii=False)
        writer.writerow([safe_cell(key), safe_cell(value)])
    return output.getvalue()

def report_text(report: dict) -> str:
    lines = ["DUCKBAY OSINT | PRODUCT RESEARCH", "Unofficial; observations supplied by the researcher.", ""]
    for k, v in report.items():
        if isinstance(v, (dict, list)):
            v = json.dumps(v, ensure_ascii=False, indent=2)
        lines.append(f"{k}: {v}")
    lines.append("\nDigest detects accidental edits; it does not certify authenticity or truth.")
    return "\n".join(lines) + "\n"

def image_privacy(path: Path) -> dict:
    """Inspect metadata container presence only in your own JPEG/PNG. Never reveal values."""
    content = bounded_file(path, 20_000_000)
    flags = []
    if content.startswith(b"\xff\xd8"):
        kind = "JPEG"
        pos = 2
        while pos + 4 <= len(content) and content[pos] == 0xff:
            marker = content[pos+1]
            if marker in (0xDA, 0xD9):
                break
            if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
                pos += 2
                continue
            length = struct.unpack(">H", content[pos+2:pos+4])[0]
            if length < 2 or pos+2+length > len(content):
                raise ValueError("Malformed JPEG metadata segment.")
            if marker == 0xE1:
                flags.append("APP1 (possible EXIF/XMP)")
            elif marker == 0xED:
                flags.append("APP13 (possible IPTC)")
            elif marker == 0xFE:
                flags.append("Comment segment")
            pos += 2+length
    elif content.startswith(b"\x89PNG\r\n\x1a\n"):
        kind = "PNG"
        pos = 8
        while pos + 12 <= len(content):
            length = struct.unpack(">I", content[pos:pos+4])[0]
            tag = content[pos+4:pos+8]
            if pos+12+length > len(content):
                raise ValueError("Malformed PNG chunk.")
            if tag in (b"eXIf", b"tEXt", b"iTXt", b"zTXt", b"tIME"):
                flags.append(tag.decode("ascii"))
            pos += 12+length
            if tag == b"IEND":
                break
    else:
        raise ValueError("Only JPEG and PNG are supported.")
    return {"format": kind, "metadata_containers_detected": sorted(set(flags)),
            "sha256": hashlib.sha256(content).hexdigest(),
            "limitation": "Container detection only. No metadata values extracted; no guarantee that a photograph is privacy-safe."}

CSS = """
:root{color-scheme:dark;--bg:#111512;--panel:#19201b;--line:#303b32;--ink:#edf2e9;--muted:#9caa9f;--accent:#e5d95f;--green:#a2ce8d}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,sans-serif}
main{max-width:1120px;margin:auto;padding:28px 22px 60px}.top{display:flex;align-items:center;gap:12px;border-bottom:1px solid var(--line);padding:10px 0 20px;margin-bottom:25px}
.duck{font-size:32px;background:#252b21;border:1px solid #485037;padding:7px;border-radius:13px}.wordmark{font-size:21px;letter-spacing:-.5px;font-weight:750}.caption,.muted{color:var(--muted);font-size:13px}.topright{margin-left:auto;text-align:right;color:var(--green);font-size:12px}
h1{font-size:clamp(28px,4.5vw,45px);letter-spacing:-1.5px;line-height:1.1;margin:0 0 9px}h2{font-size:19px;letter-spacing:-.35px;margin:0 0 14px}h3{font-size:15px;margin:0 0 6px}
p{margin:0 0 12px}a{color:#e8dd79;overflow-wrap:anywhere}a:hover{text-decoration:none}section{background:var(--panel);border:1px solid var(--line);border-radius:13px;padding:20px;margin:16px 0}
.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:13px}.three{grid-template-columns:repeat(3,minmax(0,1fr))}.wide{grid-column:1/-1}
label{display:block;color:var(--muted);font-size:12px;font-weight:650;margin-bottom:5px}input,textarea,select{font:inherit;border:1px solid #425047;border-radius:7px;background:#101611;color:var(--ink);padding:10px;width:100%;min-height:41px}textarea{min-height:88px;resize:vertical}input:focus,textarea:focus,select:focus{outline:2px solid var(--accent);outline-offset:2px}
button,.primary{border:0;border-radius:8px;padding:11px 17px;font-weight:750;background:var(--accent);color:#171a11;cursor:pointer;font:inherit;font-weight:750;text-decoration:none;display:inline-block}button.secondary{background:#252e25;color:var(--ink);border:1px solid #455044}button:hover,.primary:hover{filter:brightness(1.1)}button:focus-visible,a:focus-visible,summary:focus-visible{outline:2px solid var(--accent);outline-offset:3px}.actions{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-top:17px}.actions form{display:flex;gap:8px;flex-wrap:wrap}.tools{display:flex;flex-wrap:wrap;gap:16px;margin:12px 0}.tools a{font-weight:600}.resource summary,details summary{cursor:pointer;font-weight:700;line-height:1.5}.resource summary:focus-visible{outline-offset:3px}
.note{border-left:3px solid var(--accent);padding:11px 14px;background:#262a1c;border-radius:3px 8px 8px 3px;color:#dddfb7;margin:15px 0}.error{background:#452623;border:1px solid #9f6259;padding:14px;border-radius:8px}
.metric{padding:13px;background:#131a14;border:1px solid var(--line);border-radius:8px;min-width:0;overflow-wrap:anywhere}.metric b{font-size:22px;display:block;letter-spacing:-.6px}.resource{padding:13px 0;border-top:1px solid var(--line)}.resource:first-child{border:0}.resource p{margin:3px 0}.text{white-space:pre-wrap;overflow-wrap:anywhere}
footer{margin-top:24px;border-top:1px solid var(--line);padding-top:20px;color:var(--muted);font-size:12px}.badge{color:var(--green);text-transform:uppercase;letter-spacing:1px;font-size:11px;font-weight:700}.tag{display:inline-block;background:#273327;padding:4px 8px;border-radius:6px;color:var(--green);font-size:12px}
@media (prefers-color-scheme:light){:root{color-scheme:light;--bg:#f7f8f4;--panel:#ffffff;--line:#d6ded6;--ink:#202820;--muted:#4d5d51;--accent:#b08400;--green:#37683c}.duck{background:#edf1e5;border-color:#c5d2bf}a{color:#6d5100}input,textarea,select,.metric{background:#fff;color:var(--ink);border-color:#b7c5b7}button,.primary{background:#e5d95f;color:#171a11}button.secondary{background:#f1f4ec;border-color:#b7c5b7;color:var(--ink)}.note{background:#f8f3d8;color:#4c421d}.tag{background:#e4efe0;color:#28562c}.error{background:#fff0ed;border-color:#b85e50;color:#722d25}}
@media print{body{background:white;color:black;font:11pt/1.45 system-ui,sans-serif}main{max-width:none;padding:0}.actions,.topright{display:none}section,.metric,.note{background:white;color:black;border-color:#ccc;break-inside:avoid}a,.caption,.muted,label,footer,.badge,.tag{color:#333}.duck{background:white}.resource{break-inside:avoid}}
@media(max-width:680px){main{padding:18px 13px 40px}.grid,.three{grid-template-columns:1fr}.topright{display:none}section{padding:15px}.wide{grid-column:auto}}
"""

def page(body: str) -> bytes:
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>DuckBay OSINT</title><style>{CSS}</style></head><body><main><header class="top"><span class="duck" aria-hidden="true">🦆</span><div><div class="wordmark">DuckBay OSINT</div><div class="caption">Snooptsz · product intelligence</div></div><div class="topright">LOCAL WORKSPACE<br>NO TRACKING · NO SCRAPING</div></header>{body}<footer>DuckBay {VERSION} · MIT licensed · Unofficial, independent tool; not affiliated with eBay. User-entered data never leaves this local app unless you choose an external link. Respect privacy and platform terms.</footer></main></body></html>""".encode()

def select_input(key: str, label: str, options: tuple, values: dict) -> str:
    return f'<div><label for="{key}">{label}</label><select id="{key}" name="{key}">' + "".join(
        f'<option{" selected" if values.get(key)==v else ""}>{esc(v)}</option>' for v in options) + '</select></div>'

def field(key: str, label: str, values: dict, wide=False, area=False) -> str:
    value = esc(values.get(key, ""))
    placeholder = esc(PLACEHOLDER.get(key, ""))
    kind = ' type="date"' if key == "observed_date" else ' inputmode="decimal"' if key in ("price", "shipping") else ' inputmode="numeric"' if key == "gtin" else ""
    control = f'<textarea id="{key}" name="{key}" maxlength="{FIELDS[key]}" placeholder="{placeholder}">{value}</textarea>' if area else f'<input{kind} id="{key}" name="{key}" maxlength="{FIELDS[key]}" value="{value}" placeholder="{placeholder}">'
    return f'<div class="{"wide" if wide else ""}"><label for="{key}">{label}</label>{control}</div>'

def form_page(token: str, values=None, error="", notice="") -> bytes:
    v = values or {}
    e = f'<p role="alert" class="error">{esc(error)}</p>' if error else ""
    n = f'<p role="status" class="note">{esc(notice)}</p>' if notice else ""
    return page(f"""
        <div class="badge">Research notebook</div><h1>Investigate the product.<br>Not the person.</h1>
        <p class="muted">A compact workstation for marketplace verification, consumer safety, provenance and evidence notes.</p>
        <nav class="tools" aria-label="Report tools"><a href="/import">Reopen saved report</a><a href="/demo">Try fictional example</a></nav>
        {e}{n}<form method="post" action="/analyze"><input type="hidden" name="csrf" value="{token}">
        <section><h2>Product details</h2><div class="grid">
        {field("product","Product name",v)}{field("model","Model / MPN",v)}
        {field("url","Public eBay item URL",v,True)}
        {field("gtin","Barcode / GTIN (optional)",v)}{select_input("condition","Condition",CONDITIONS,v)}
        {select_input("marketplace","Marketplace (item URL takes precedence)",MARKETPLACES,v)}
        {field("observed_date","Date observed (optional)",v)}
        </div></section>
        <section><h2>Price comparison</h2><p class="muted">Compare delivered prices in the same currency and condition. Include shipping where known; no live prices are fetched.</p><div class="grid">
        {select_input("currency","Currency",CURRENCIES,v)}{field("price","Listing price",v)}
        {field("shipping","Listing shipping (optional)",v)}
        {field("comparables","Comparable delivered totals (up to 40, comma separated)",v,True,True)}
        </div></section>
        <section><h2>Evidence notebook</h2><div class="grid">
        {field("observations","What was observed?",v,True,True)}
        {field("corroboration","Independent corroboration / uncertainty",v,True,True)}
        {field("source_urls","Independent public source URLs",v,True,True)}
        {select_input("status","Your assessment",STATUS,v)}
        </div><div class="note">An unusual listing is not proof of fraud. Never record private addresses, contact information or personal identifiers.</div></section>
        <div class="actions"><button type="submit">Prepare research report</button><span class="muted">No account, API key or remote database required.</span></div></form>
        <section><h2>Photo privacy checklist</h2><p>For photos you own, check visible labels, background details and metadata before uploading. A local JPEG/PNG container audit is available via <code>python duckbay.py image-privacy YOUR_PHOTO</code>. It does not extract metadata values.</p></section>
    """)

def import_page(token: str, error="") -> bytes:
    message = f'<p role="alert" class="error">{esc(error)}</p>' if error else ""
    return page(f"""
        <h1>Reopen a saved report</h1>
        <p class="muted">Open a DuckBay JSON export locally, copy its text, and paste it below.
        DuckBay checks the checksum and restores editable fields. It does not verify the source claims.</p>
        {message}
        <form method="post" action="/import">
        <input type="hidden" name="csrf" value="{token}">
        <section><label for="payload">Exported DuckBay report (JSON)</label>
        <textarea id="payload" name="payload" maxlength="{MAX_BODY}" required rows="12" spellcheck="false" autocomplete="off"></textarea></section>
        <div class="actions"><button type="submit">Review report fields</button><a href="/">Back to new report</a></div>
        </form>
    """)


def report_page(token: str, r: dict, signing_key: bytes = b"") -> bytes:
    stats = r["prices"]
    def metric(label, value):
        return f'<div class="metric"><span class="muted">{esc(label)}</span><b>{esc(value)}</b></div>'
    metrics = metric("Listing total", f'{r["currency"]} {stats["listing_total"]}' if stats["listing_total"] else "Not entered")
    metrics += metric("Manual sample", f'{stats["sample_count"]} items') + metric("Sample median", f'{r["currency"]} {stats["median"]}' if "median" in stats else "Not available")
    diff = f'<p>Difference from sample median: <b>{esc(stats["difference_from_median_percent"])}%</b>. Not a fraud score.</p>' if "difference_from_median_percent" in stats else ""
    range_html = f'<p>Sample range: {esc(r["currency"])} {esc(stats["min"])} – {esc(stats["max"])} · mean {esc(stats["mean"])}</p>' if "min" in stats else ""
    spread_html = f'<p>Middle 50%: {esc(stats["q1"])} – {esc(stats["q3"])} · IQR {esc(stats["iqr"])}</p>' if "iqr" in stats else ""
    sample = (f'<details><summary>View {stats["sample_count"]} supplied comparison prices</summary><p class="text">{esc(r["currency"])}: {esc(", ".join(stats["comparables"]))}</p></details>' if stats["sample_count"] else "")
    resources = "".join(f'<div class="resource"><h3><a href="{esc(url)}" target="_blank" rel="noopener noreferrer">{esc(name)}</a></h3><p class="muted">{esc(note)}</p></div>' for name,url,note in lookup_links(r))
    evidence = "".join(f'<p class="text">{esc(u)}</p>' for u in r["sources_user_supplied"]) or '<p class="muted">No independent sources entered.</p>'
    notes = esc(r["observations"] or "Not entered")
    corroboration = esc(r["corroboration"] or "Not entered")
    payload = esc(report_json(r))
    signature = export_token(signing_key, r)
    return page(f"""
    <div class="badge">Research report · user-entered evidence</div><h1>{esc(r["product"] or "Marketplace product")}</h1>
    <p class="muted">Prepared {esc(r["created_utc"])} · Observed {esc(r["observed_date"] or "date not entered")} · {esc(r["marketplace"])} · {esc(r["condition"])} · {esc(r["model"] or "No model entered")}</p>
    <div class="actions"><a href="/" class="primary">New report</a><form method="post" action="/export"><input type="hidden" name="csrf" value="{token}"><input type="hidden" name="payload" value="{payload}"><input type="hidden" name="signature" value="{signature}"><button type="submit" formaction="/edit" class="secondary">Edit report</button><button name="format" value="json" class="secondary">Export JSON</button> <button name="format" value="csv" class="secondary">Export CSV</button> <button name="format" value="txt" class="secondary">Export text</button></form></div>
    <section><h2>Comparison snapshot</h2><div class="grid three">{metrics}</div>{diff}{range_html}{spread_html}{sample}<p class="muted">{esc(stats["comparison_basis"])} Manually supplied comparables, not independently collected market data.</p></section>
    <section><h2>Verification notebook</h2><p class="tag">{esc(r["status_user_assigned"])}</p><div class="grid"><div class="metric"><label>Barcode check</label>{esc(r["gtin"]["state"])} · {esc(r["gtin"]["value"] or "—")}<p class="muted">Check digit only, not authenticity.</p></div><div class="metric"><label>Observed product information</label><div class="text">{notes}</div></div><div class="wide"><label>Corroboration</label><p class="text">{corroboration}</p><label>Recorded public sources (not fetched)</label>{evidence}</div></div></section>
    <section><details><summary>Research links</summary><p class="muted">Open only the sources you need. Third-party sites have their own privacy and access terms. DuckBay makes no remote requests.</p>{resources}</details></section>
    <section><h2>Report integrity</h2><p class="muted">SHA-256 checksum for detecting accidental changes; not a signature or proof of truth.</p><p class="text">{esc(r["sha256"])}</p><p class="muted">Verify an exported JSON file using <code>python duckbay.py verify-report duckbay-report.json</code>. Use your browser’s Print command to save a printable copy.</p></section>
    <div class="note">A listing, a barcode check or a price comparison is a lead, never proof of wrongdoing. Independently corroborate and report through appropriate channels.</div>
    """)

class Server(ThreadingHTTPServer):
    daemon_threads = True
    def __init__(self, address):
        if address[0] != "127.0.0.1":
            raise ValueError("DuckBay binds to IPv4 loopback only.")
        self.csrf = secrets.token_urlsafe(32)
        self.export_key = secrets.token_bytes(32)
        super().__init__(address, Handler)

class Handler(BaseHTTPRequestHandler):
    server_version = "DuckBay"
    sys_version = ""
    def setup(self):
        super().setup()
        self.connection.settimeout(5)
    def log_message(self, *args):
        pass  # no request/URL logging
    def send(self, code, body: bytes, kind="text/html; charset=utf-8", filename=None):
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(body)
    def host_ok(self):
        hosts = self.headers.get_all("Host", [])
        return len(hosts) == 1 and hosts[0] in (f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}")
    def do_GET(self):
        if not self.host_ok():
            return self.send(403, b"Forbidden host", "text/plain")
        if self.path == "/health":
            return self.send(200, json.dumps({"status": "ok", "version": VERSION, "mode": "local-only"}).encode(), "application/json; charset=utf-8")
        if self.path == "/import":
            return self.send(200, import_page(self.server.csrf))
        if self.path == "/demo":
            return self.send(200, form_page(self.server.csrf, DEMO_INPUT,
                notice="Fictional example only. Edit the fields or prepare a sample report."))
        if self.path != "/":
            return self.send(404, b"Not found", "text/plain")
        self.send(200, form_page(self.server.csrf))
    def do_POST(self):
        if not self.host_ok():
            return self.send(403, b"Forbidden host", "text/plain")
        origin = self.headers.get("Origin")
        if origin is not None and origin != f'http://{self.headers["Host"]}':
            return self.send(403, b"Forbidden origin", "text/plain")
        if self.headers.get("Sec-Fetch-Site") in ("cross-site", "same-site"):
            return self.send(403, b"Cross-site form rejected", "text/plain")
        if self.path not in ("/analyze", "/export", "/edit", "/import"):
            return self.send(404, b"Not found", "text/plain")
        if self.headers.get("Content-Type", "").split(";")[0] != "application/x-www-form-urlencoded":
            return self.send(415, b"Unsupported form type", "text/plain")
        try:
            if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length", [])) != 1:
                raise ValueError
            count = int(self.headers.get("Content-Length", "-1"))
        except ValueError:
            count = -1
        if not 0 <= count <= MAX_BODY:
            return self.send(413, b"Form too large", "text/plain")
        try:
            raw = self.rfile.read(count)
            if len(raw) != count:
                raise ValueError
            fields = parse_qs(raw.decode(), keep_blank_values=True, max_num_fields=30, errors="strict")
            if any(len(v) != 1 for v in fields.values()):
                raise ValueError
            data = {k:v[0] for k,v in fields.items()}
            allowed = {
                "/analyze": set(FIELDS) | {"csrf"},
                "/export": {"csrf", "payload", "signature", "format"},
                "/edit": {"csrf", "payload", "signature"},
                "/import": {"csrf", "payload"},
            }[self.path]
            if not data.keys() <= allowed:
                raise ValueError
        except (ValueError, UnicodeError, TimeoutError):
            return self.send(400, b"Malformed request", "text/plain")
        csrf = data.get("csrf", "")
        if not csrf.isascii() or not secrets.compare_digest(csrf, self.server.csrf):
            return self.send(403, b"Invalid form token", "text/plain")
        if self.path == "/analyze":
            try:
                return self.send(200, report_page(self.server.csrf, make_report(data), self.server.export_key))
            except ValueError as e:
                return self.send(400, form_page(self.server.csrf, data, str(e)))
        if self.path == "/import":
            try:
                report = strict_json(data.get("payload", ""))
                values = report_to_input(report)
                return self.send(200, form_page(self.server.csrf, values,
                    notice="Report checksum matches. Review the restored fields and assessment before preparing a new report."))
            except (ValueError, TypeError, RecursionError):
                return self.send(400, import_page(self.server.csrf,
                    "Could not reopen this report. Check the JSON, checksum and supported version."))
        try:
            report = strict_json(data.get("payload", ""))
            signature = data.get("signature", "")
            if (not isinstance(report, dict) or report.get("schema") != VERSION or not verify_report(report) or
                not re.fullmatch(r"[a-f0-9]{64}", signature) or
                not secrets.compare_digest(signature, export_token(self.server.export_key, report))):
                raise ValueError
            if self.path == "/edit":
                return self.send(200, form_page(self.server.csrf, report_to_input(report),
                    notice="Review or refine the fields, then prepare a new report."))
            fmt = data.get("format")
            if fmt == "json":
                return self.send(200, report_json(report).encode(), "application/json; charset=utf-8", "duckbay-report.json")
            if fmt == "csv":
                return self.send(200, report_csv(report).encode("utf-8-sig"), "text/csv; charset=utf-8", "duckbay-report.csv")
            if fmt == "txt":
                return self.send(200, report_text(report).encode(), "text/plain; charset=utf-8", "duckbay-report.txt")
        except (ValueError, TypeError, RecursionError):
            pass
        return self.send(400, b"Invalid report action", "text/plain")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"DuckBay {VERSION}")
    sub = parser.add_subparsers(dest="command")
    serve = sub.add_parser("serve", help="run local browser app")
    serve.add_argument("--port", type=int, default=8765)
    img = sub.add_parser("image-privacy", help="check metadata container presence in a photo YOU own")
    img.add_argument("path", type=Path)
    verify = sub.add_parser("verify-report", help="check a local exported JSON report's checksum")
    verify.add_argument("path", type=Path)
    create = sub.add_parser("create-report", help="generate a report from a local JSON input file")
    create.add_argument("path", type=Path)
    reopen = sub.add_parser("reopen-report", help="restore editable input JSON from a checksummed report")
    reopen.add_argument("path", type=Path)
    fingerprint = sub.add_parser("fingerprint", help="hash an authorised local evidence file; no contents or path displayed")
    fingerprint.add_argument("path", type=Path)
    check = sub.add_parser("verify-evidence", help="compare a local file with an expected SHA-256")
    check.add_argument("path", type=Path)
    check.add_argument("sha256")
    args = parser.parse_args()
    try:
        if args.command == "image-privacy":
            print(report_json(image_privacy(args.path)))
            return
        if args.command == "verify-report":
            report = load_json_file(args.path)
            if not verify_report(report):
                raise ValueError("Report integrity check failed (invalid or changed report).")
            print("Checksum matches; this does not verify evidence or authorship.")
            return
        if args.command == "create-report":
            print(report_json(report_from_input(load_json_file(args.path))))
            return
        if args.command == "reopen-report":
            print(report_json(report_to_input(load_json_file(args.path))))
            return
        if args.command == "fingerprint":
            print(report_json(evidence_fingerprint(args.path)))
            return
        if args.command == "verify-evidence":
            if not check_evidence(args.path, args.sha256):
                raise ValueError("Evidence fingerprint does not match.")
            print("Fingerprint matches; this does not verify origin or truth.")
            return
        server = Server(("127.0.0.1", getattr(args, "port", 8765)))
        print(f"DuckBay {VERSION} · http://127.0.0.1:{server.server_port}/ · Ctrl+C to stop", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
    except (ValueError, OSError, RecursionError) as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
