# Runtime policy proxy (Python/MCP) vs compile-time capability safety (`anomalyco/blood`)

Both approaches try to keep code from touching files or commands it should not touch, but they work at different stages.

## Which Blood?

This folder specifically refers to [`anomalyco/blood`](https://github.com/anomalyco/blood) (`blood-lang.org`, MIT, `needs` / `fails` / `service` / `layer` / `provide`). It is **not** [`jkindrix/blood`](https://github.com/jkindrix/blood), a separate research compiler with algebraic `effect` / `deep handler` syntax, generational references, and a BLAKE3 content-addressed store.

As of December 2026, `anomalyco/blood` is pre-alpha (`v0.0.25`) with evolving ownership checks, experimental Windows x86_64 support, and unaudited TLS/crypto. The `.blood` file here has not been compiled locally; it is a side-by-side design comparison written against the verified syntax in the `anomalyco/blood` docs.

## Side-by-side comparison

| Dimension | PermGate (Python + MCP) | `anomalyco/blood` prototype |
| --- | --- | --- |
| When checks run | Runtime, on each MCP tool call | Compile time, via `needs { ... }` and `fails { ... }` |
| What it stops | Bad arguments from an untrusted agent (`../../.env`, `rm -rf`, secret leaks) | Functions silently calling undeclared side effects (e.g. `Shell` when only `WorkspaceFs` is granted) |
| Swapping fake handlers in tests | Pass a mock `prompt_fn` / `AuditLogger` to `GateRunner` | Wrap the test call in `provide { WorkspaceFsStub, AuditLogStub } { ... }` |
| Handles dynamic prompt injection? | Yes (inspects the actual path or command string at runtime) | Only indirectly; once a capability is granted, value-level checks still have to run at runtime |
| Maturity right now | Production-familiar Python ecosystem, easy to plug into any MCP client | Pre-alpha, breaking changes before 1.0, unaudited TLS/crypto |

## Takeaway

For LLM agents today, compile-time capabilities cannot replace a runtime policy check because the model picks tool arguments dynamically at runtime. What a Blood-style capability system gives you is a stronger guarantee around the host tool code itself: a `read_only_helper` cannot accidentally shell out or write to disk because the compiler rejects it unless `Shell` is explicitly in `needs { ... }`.
