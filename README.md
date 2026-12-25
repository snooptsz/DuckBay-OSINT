# DuckBay OSINT 🦆

**Snooptsz · product intelligence**

A local-first, independent, open-source marketplace research notebook. Research
products, compare market observations and document evidence without scraping or
profiling private individuals. Not affiliated with or endorsed by eBay.

**v0.4.0 · Python 3.10+ standard library only · MIT**

## Start in under a minute

Clone or download this repository, then run from its directory:

```sh
python3 duckbay.py
```

Open **http://127.0.0.1:8765/**. Windows users can use `py duckbay.py`.
Ctrl+C stops the server. To select another local port:

```sh
python3 duckbay.py serve --port 8877
```

There is no installation step, remote database, account, API key, telemetry or
recurring cloud cost. DuckBay refuses to bind outside IPv4 loopback; it is not
an internet-facing production server. Do not port-forward it.

## Capabilities

| Capability | What it actually does |
|---|---|
| Listing links | Normalises direct supported eBay item links and removes query tracking parameters; never fetches the listing |
| Product identifiers | Validates GTIN-8, -12, -13 and -14 check digits; not an authenticity determination |
| Regional research | Builds manual marketplace-specific product and sold search links plus official resources; confirm filters on the target site |
| Pricing | Calculates delivered listing total, sample min/max, mean, median, quartiles and difference from median using manually supplied data |
| Evidence | Records observation date, notes, public sources, corroboration and investigator-assigned status |
| Exports | JSON, spreadsheet-safe CSV and plain-text files; no automatic persistence |
| Edit and reopen | Edit a current report or paste a checksummed JSON export (v0.2.0 onward); manually review restored inputs and recalculate all statistics |
| Demo | A clearly fictional example to explore the workflow, without making external requests |
| Interface | Responsive, automatic light/dark appearance and collapsible research links; no JavaScript or external assets |
| Integrity | Verify current, v0.3.0 and v0.2.0 JSON checksums; not a signature, evidence certification or proof of authorship |
| Local evidence fingerprints | SHA-256 and byte count for authorised files up to 100 MB; no file path or contents in output |
| Headless research | Create reports from a validated local input JSON; no browser or additional services required |
| Print | Use the browser’s Print command to produce a locally printable report |
| Photo privacy | Detects JPEG/PNG metadata containers in images you own; does not reveal metadata values |
| Safety & provenance | Direct links to government recalls, barcode resources, image comparison, archives, cultural property and wildlife references |

The **EXAMPLE-REPORT.json** file is fictional and illustrates the report shape.
A separate documented recall fixture in the tests demonstrates recording a
public government source rather than relying on a live listing.

## Local command-line utilities

```sh
# Check an exported v0.2.0, v0.3.0 or v0.4.0 JSON report for accidental changes:
python3 duckbay.py verify-report duckbay-report.json

# Detect metadata container presence in a photo YOU own (max 20 MB):
python3 duckbay.py image-privacy my_photo.jpg

# Generate a report from an explicit, local JSON input:
python3 duckbay.py create-report EXAMPLE-INPUT.json > duckbay-report.json

# Reopen a saved report as editable input JSON:
python3 duckbay.py reopen-report duckbay-report.json > duckbay-input.json

# Fingerprint an authorised local evidence file (max 100 MB):
python3 duckbay.py fingerprint evidence-file.pdf

# Verify an evidence file against a previously recorded SHA-256:
python3 duckbay.py verify-evidence evidence-file.pdf EXPECTED_SHA256
```

In the browser, select **Edit report** on the results page, or **Reopen saved report**
on the home page. Paste the text from a previously exported DuckBay JSON file.
The restored inputs remain editable and nothing is automatically saved or fetched.
The checksum detects accidental changes only; it does not authenticate the original
report or its source claims. The next report recalculates all statistics.

The fingerprint output deliberately excludes names, paths and file contents.
Keep the digest in an independently controlled evidence note and protect your
original file. Never commit real reports, confidential files or local evidence
to a public repository. An unkeyed digest does not authenticate provenance.

Use `EXAMPLE-INPUT.json` as the input template: fields are strings matching
the product form. Unknown fields, duplicate JSON keys, oversized input and
non-finite JSON numbers are rejected. Manual source URLs are not fetched.

The image audit is a basic container-level warning only, not a full image
decoder, metadata cleaner or privacy guarantee. Recomputed checksums can be
forged, so preserve trusted original copies when integrity matters.

## Tests

```sh
python3 -m unittest discover -s tests -v
python3 scripts/smoke.py
```

The unit and HTTP integration suite includes synthetic observations and documented public-safety fixtures; the smoke
script starts a separate Python process and exercises actual loopback HTTP,
form submission, all three exports, checksum checking, cross-origin
rejection, a 2026 public safety notice, CLI fingerprint verification, report editing and reopening. The page-size regression check enforces a 64 KiB budget for representative pages and verifies the absence of external assets or JavaScript. The public OPSS fixture is derived from this official record:
https://www.gov.uk/product-safety-alerts-reports-recalls/product-recall-hai-bao-er-baby-rattle-sold-via-ebay-2204-0316

A second fixture is based on the independently reviewed UK OPSS public record,
"Product Recall: 4 Gang Extension Lead sold via eBay (2603-0174)":
https://www.gov.uk/product-safety-alerts-reports-recalls/product-recall-4-gang-extension-lead-sold-via-ebay-2603-0174

The v0.4.0 suite includes 55 automated tests and nine independent-process scenarios.

No tests fetch eBay pages or collect marketplace account data. A public source
can be independently consulted by a researcher before entering evidence.

## Responsible use & limitations

- Research products, public consumer protection information and legitimate
  business claims only. Do not enter private addresses, personal identifiers,
  contact details or unrelated personal information.
- No scraping, anti-bot evasion, profile aggregation, location inference or
  unattended external data requests. Third-party sites have their own access
  terms. Opening an external link intentionally sends its search query to the
  external service.
- Compare like with like: currency, condition, variant and shipping. A small
  manual sample is not representative market intelligence. A pricing anomaly
  or reused image does not establish wrongdoing.
- Corroboration status is user-assigned, not independently certified. A valid
  barcode does not guarantee that goods are genuine.
- Data lives in the local report page until deliberately exported. The browser
  itself may retain page state or files under its own settings.
- Production eBay API integration is not implemented; review eligibility,
  authorised purpose and terms before adding it.
  https://developer.ebay.com/api-docs/buy/browse/basics/overview.html
- Check branding and trademark requirements before broader distribution.

## Licence and contribution

MIT; see LICENSE. Copyright (c) 2026 Snooptsz.
See CONTRIBUTING.md and SECURITY.md. The project is an early local prototype,
not a fully audited digital-forensics tool.
