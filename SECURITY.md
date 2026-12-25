# Security policy

DuckBay is a local-only research tool. Do not expose it to the internet.
Please report potential security vulnerabilities privately using GitHub's
private vulnerability reporting if enabled, rather than posting sensitive
details in public issues. If unavailable, contact the project maintainer
through a verified private channel. Provide a minimal reproduction using
synthetic information; never submit credentials, user records or private
marketplace information. Do not test systems you do not own or administer.

The current development release is v0.4.0. No security audit or forensic
certification is claimed. Local controls are defence in depth, not a guarantee.

Saved-report imports use an unkeyed integrity digest only. Imported inputs are
validated and shown for review; derived statistics are recomputed. In-session
editing requires the current process’s signed payload and form token. The
app does not automatically write reports to disk.
