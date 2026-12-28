# PermGate

> **An open-source AI Agent Permission Firewall & Safety Proxy for MCP (Model Context Protocol).**

PermGate sits between an AI agent and powerful local tools (`read_file`, `write_file`, `run_cmd`) so agents can be useful **without leaking secrets, deleting files, or running unsafe commands**.

> **Status:** Early build (`v0.1` in progress). Designed for **100% free, local, zero-API-key** execution.

---

## Why PermGate?

Think of PermGate as a **security guard with a rulebook** standing between an AI agent and your computer:

- **Declarative Policy Engine (`permgate.yaml`)** — allowlists, block patterns (`.env`, `~/.ssh`, `rm -rf`), read-only vs write rules, and command allowlists.
- **Decision Modes** — `ALLOW`, `DENY`, `ASK` (human-in-the-loop terminal approval), and **Dry-Run Mode** (preview diffs before touching real files or executing commands).
- **Secret Redaction** — automatically masks detected API keys and tokens in tool outputs before they reach the agent.
- **Structured Audit Logs (JSONL)** — timestamp, tool, redacted args, matched rule, decision, latency (ms), and user action.
- **CLI Summary** — `permgate stats` and `permgate logs` for quick visibility into allowed vs blocked actions and proxy overhead.
- **20+ Adversarial Eval Suite** — deterministic, zero-API-key bypass tests (path traversal, symlink tricks, obfuscated shell commands, secret exfiltration, prompt-injection-style tool arguments).
- **R&D Comparison Prototype in Blood (`anomalyco/blood`)** — side-by-side comparison of **runtime policy enforcement (Python + MCP)** vs **compile-time capability safety (`needs`, `fails`, `service`, `layer`, `provide`)**.

---

## Architecture

```mermaid
flowchart LR
    A["AI Agent"] -->|"MCP Tool Call"| B["PermGate Proxy"]
    B --> C{"Policy Engine<br/>(permgate.yaml)"}
    C -->|"DENY"| D["Block + Log"]
    C -->|"ASK"| E["Human Approval<br/>(Terminal y/N)"]
    C -->|"ALLOW"| F["Dry-Run Preview<br/>or Execute Tool"]
    E -->|"Approved"| F
    E -->|"Rejected"| D
    F --> G["Secret Redactor"]
    G --> H["JSONL Audit Log<br/>+ Redacted Output"]
    H --> A
```

---

## Roadmap

- [ ] **Phase 1:** Policy engine, secret redactor, JSONL audit logger, and unit tests
- [ ] **Phase 2:** FastMCP proxy (`read_file`, `write_file`, `run_cmd`), HITL `ASK` prompts, dry-run diffs, and `permgate stats` / `logs` CLI
- [ ] **Phase 3:** 20+ deterministic adversarial eval suite (with scorecard) + 30-second rogue-agent demo
- [ ] **Phase 4:** `anomalyco/blood` typed-effect comparison prototype + full docs & benchmarks

---

## Note on the Blood Prototype

The planned R&D comparison module specifically references **`anomalyco/blood`** (`blood-lang.org`, MIT) — **not** `jkindrix/blood` (a separate research compiler).  
`anomalyco/blood` is **pre-alpha** with experimental Windows support and **unaudited crypto/TLS**, so it is included strictly as a conceptual compile-time capability comparison rather than a production runtime dependency.

---

## Honest Security Limitations

PermGate is a **defense-in-depth application-layer guardrail**, not a replacement for OS-level isolation. In production with untrusted agents or code execution, pair it with real sandboxing (containers, restricted OS users, seccomp/AppArmor, or microVMs).

See [SECURITY.md](SECURITY.md) for scope and reporting guidance.

---

## License

[MIT](LICENSE)
