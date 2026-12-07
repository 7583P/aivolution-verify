# Security Policy — AIVOLUTION Verify Open-Source Core

Maintained by **Matias Games DEV**.

## Reporting a Vulnerability
Please report security issues privately rather than opening a public GitHub issue. Include reproduction steps, affected package, and impact assessment.

## Security Guarantees & Boundaries
- Local CLI runner never uploads private source code and blocks `.env*`, `*.pem`, `*.key`, symlinks, and traversal paths.
- Cryptographic signatures (`Ed25519`) prove integrity only — they NEVER elevate `SELF_REPORTED` claims to independent verification.
- Zero third-party runtime npm dependencies in the staged MIT core; build-time devDependencies use MIT (`@types/node`) and Apache-2.0 (`typescript`), both fully MIT-compatible.
