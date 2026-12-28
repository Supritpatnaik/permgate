# permgate

Local MCP proxy that gates `read_file`, `write_file`, and `run_cmd` behind a YAML policy file. Built for local testing and agent safety experiments without any paid API keys.

Work in progress. Code is landing in small steps.

## What it will do

- Check every MCP tool call against `permgate.yaml` (allow paths, deny patterns like `.env` or `~/.ssh`, command allowlists).
- Return `allow`, `deny`, or prompt in the terminal (`ask`) before running risky calls.
- Preview file edits and commands in dry-run mode without touching disk.
- Mask API keys and tokens in tool output before returning it to the agent.
- Log calls as JSONL with tool name, redacted args, matched rule, decision, and latency, plus `permgate stats` and `permgate logs`.
- Run a local adversarial test suite (path traversal, symlink escapes, obfuscated shell commands, secret leaks) with a pass/fail summary.

I am also putting a small side-by-side prototype in `rd-blood-comparison/` using [`anomalyco/blood`](https://github.com/anomalyco/blood) (not `jkindrix/blood`, which is a different compiler). Blood is still pre-alpha and its TLS/crypto are unaudited, so that folder is only for comparing compile-time capability signatures (`needs`, `fails`, `service`, `layer`, `provide`) against a runtime Python proxy.

## Limits

This is an application-layer check, not an OS sandbox. If you run untrusted agents in production, you still need containers, restricted OS users, or a microVM.

See [SECURITY.md](SECURITY.md) for bug reports and scope.

## License

MIT
