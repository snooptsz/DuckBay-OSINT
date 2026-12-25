# Changelog

## 0.4.0
- Edit report fields in the browser and recalculate a new report.
- Reopen previously exported v0.2.0, v0.3.0 and current JSON reports with checksum
  and input validation; restore editable inputs via the CLI.
- Clearly fictional onboarding example, collapsible research links and
  comparison sample, automatic light/dark appearance and responsive controls.
- No new dependencies, remote requests, database, JavaScript or telemetry.
- 55 automated tests and nine separate-process smoke scenarios.

## 0.3.0
- Headless JSON report generation using bounded, validated local input.
- Backward-compatible verification of v0.2.0 report checksums.
- Local evidence fingerprints (SHA-256 and byte count), with an explicit verification command.
- Strict JSON duplicate-key and non-finite-number rejection, bounded local file reads,
  and rejection of unexpected form keys.
- Printable browser reports; updated documentation, examples and security policy.
- 41 automated tests and seven independent-process smoke scenarios, including
  a 2026 UK official product-safety record.
- No external dependencies, scraping, hosted service, telemetry or paid API.

## 0.2.0
- Delivered-price calculations, interquartile range and richer comparison display.
- Regional product/sold search and optional observation date.
- JSON integrity digest, offline report verifier, text export and signed
  in-session browser export payload.
- Loopback enforcement, origin/host checks, unique form fields, ASCII-token
  validation, bounded request handling and permissions-policy response header.
- Expanded reference library.
- 31 unit/HTTP tests and five separate-process HTTP smoke scenarios.
- No external HTTP fetches, scraping, paid service or installed dependencies.

## 0.1.0
- First local product research notebook, barcode validation, price comparisons,
  evidence notes, research links, JSON/CSV export and own-photo privacy audit.
