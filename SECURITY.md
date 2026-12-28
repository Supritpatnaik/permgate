# Security

PermGate checks MCP tool calls in user space. It does not replace OS isolation (containers, least-privilege users, seccomp, or microVMs). Do not rely on it alone to run untrusted code.

If you find a policy bypass, symlink escape, or redaction miss, open a private security advisory on GitHub with the policy file, the tool call, what happened, and what you expected.
