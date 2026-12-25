# Security Policy

AegisGate is a defensive, offline, read-only IAM analysis tool by Cyberjay.
It analyses an exported identity snapshot that the operator supplies. It
contacts no identity provider, makes no network calls, handles no credentials,
and changes nothing in any directory or cloud account. Bundled data is
synthetic (see the README).

- Use it only on identity exports from organisations you own or are
  authorised to review.
- Identity exports can contain sensitive identifiers (names, departments,
  manager chains, permission assignments). The static UI runs entirely in
  your browser, renders imported data with `textContent` only, and uploads
  nothing. Do not paste secrets, tokens or passwords into the UI or issues.
- Findings are triage signals for access review, not proof of compromise.

## Reporting a vulnerability

Open a GitHub issue with a minimal, redacted, synthetic reproduction, or use
GitHub private vulnerability reporting on the repository if enabled for
anything sensitive. Maintainer: Cyberjay.

Only the latest release on the default branch is supported. Zero runtime
dependencies; CI runs the test suite on Node 20 and 22.
