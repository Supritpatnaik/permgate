# Security Policy

## Scope

PermGate is an open-source **application-layer permission firewall** for MCP (Model Context Protocol) tool calls.

It is **not** a complete OS sandbox. Do not rely on PermGate alone to isolate untrusted or adversarial code execution in production. Always combine it with OS-level boundaries such as containers, least-privilege users, read-only mounts, network restrictions, or microVMs.

## Known Non-Production Component

The planned `rd-blood-comparison/` prototype models tool boundaries using [`anomalyco/blood`](https://github.com/anomalyco/blood), which is **early pre-alpha** with **unaudited TLS/crypto** and is not used as a production runtime dependency.

## Reporting a Vulnerability

If you discover a policy bypass, symlink/traversal escape, redaction miss, or unsafe default:

1. Please open a **private security advisory** on GitHub (preferred) instead of posting exploit details publicly.
2. Include the minimal reproduction case, policy file used, expected decision, and actual decision.
3. Contributions that add a failing regression case to the adversarial eval suite are warmly welcome.
