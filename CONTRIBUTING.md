# Contributing

Keep DuckBay free, dependency-free, transparent and product-focused.
Changes should work with standard Python, include deterministic unit tests,
and respect approved API access, data minimisation and human verification.

Do not propose private-profile aggregation, location tracking, bypassing platform
controls, unauthorised collection, or automated allegations against individuals.
Use synthetic examples and public institutional records. Never commit exported
real case reports, credentials or identifiers.

Before opening a pull request:
1. Run `python3 -m unittest discover -s tests -v`.
2. Run `python3 scripts/smoke.py`.
3. Update the documentation and report any tests that could not run.
