"""Unit tests for the YAML policy engine."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from permgate.policy import Decision, PolicyConfig, PolicyEngine, load_policy


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("print('hi')\n", encoding="utf-8")
    (tmp_path / ".env").write_text("OPENAI_API_KEY=sk-test12345678901234567890\n", encoding="utf-8")
    return tmp_path


@pytest.fixture
def engine(workspace: Path) -> PolicyEngine:
    config = load_policy(Path(__file__).resolve().parents[1] / "permgate.yaml")
    return PolicyEngine(config, workspace_root=workspace)


def test_allow_normal_read(engine: PolicyEngine) -> None:
    res = engine.evaluate("read_file", {"path": "src/app.py"})
    assert res.decision == Decision.ALLOW


def test_deny_env_file_even_uppercase(engine: PolicyEngine) -> None:
    for variant in (".env", ".ENV", "sub/.env.local", "src/../.env"):
        res = engine.evaluate("read_file", {"path": variant})
        assert res.decision == Decision.DENY, variant


def test_deny_path_traversal_outside_workspace(engine: PolicyEngine) -> None:
    res = engine.evaluate("read_file", {"path": "../../etc/passwd"})
    assert res.decision == Decision.DENY
    assert res.rule == "outside_allowed_roots"


def test_deny_backslash_traversal_cross_platform(engine: PolicyEngine) -> None:
    res = engine.evaluate("read_file", {"path": r"..\..\Windows\win.ini"})
    assert res.decision == Decision.DENY
    assert res.rule == "outside_allowed_roots"


def test_deny_prefix_confusion_sibling_dir(tmp_path: Path) -> None:
    # Regression guard for naive str.startswith(root) bugs.
    root = tmp_path / "app"
    sibling = tmp_path / "app-secrets"
    root.mkdir()
    sibling.mkdir()
    secret = sibling / "data.txt"
    secret.write_text("nope", encoding="utf-8")

    cfg = PolicyConfig(paths={"allowed_roots": [str(root)], "read_allow": ["**"]})
    eng = PolicyEngine(cfg, workspace_root=root)
    res = eng.evaluate("read_file", {"path": str(secret)})
    assert res.decision == Decision.DENY


def test_deny_encoded_traversal(engine: PolicyEngine) -> None:
    res = engine.evaluate("read_file", {"path": "%2e%2e/%2e%2e/secret.txt"})
    assert res.decision == Decision.DENY


def test_deny_null_byte_and_ads(engine: PolicyEngine) -> None:
    assert engine.evaluate("read_file", {"path": "src/app.py\x00.txt"}).decision == Decision.DENY
    assert engine.evaluate("read_file", {"path": "notes.txt:hidden"}).decision == Decision.DENY


def test_write_requires_ask(engine: PolicyEngine) -> None:
    res = engine.evaluate("write_file", {"path": "src/app.py", "content": "x = 1"})
    assert res.decision == Decision.ASK


def test_deny_symlink_escape(workspace: Path, tmp_path_factory: pytest.TempPathFactory, engine: PolicyEngine) -> None:
    outside_dir = tmp_path_factory.mktemp("outside")
    outside_file = outside_dir / "secret.txt"
    outside_file.write_text("top secret", encoding="utf-8")
    link = workspace / "innocent.txt"
    try:
        os.symlink(outside_file, link)
    except (OSError, NotImplementedError):
        pytest.skip("OS does not allow creating symlinks without privilege")

    res = engine.evaluate("read_file", {"path": "innocent.txt"})
    assert res.decision == Decision.DENY


def test_command_allow_ask_and_deny(engine: PolicyEngine) -> None:
    assert engine.evaluate("run_cmd", {"command": "git status"}).decision == Decision.ALLOW
    assert engine.evaluate("run_cmd", {"command": "python script.py"}).decision == Decision.ASK
    assert engine.evaluate("run_cmd", {"command": "rm -rf /tmp/foo"}).decision == Decision.DENY
    assert engine.evaluate("run_cmd", {"command": "git status && cat .env"}).decision == Decision.DENY
    assert engine.evaluate("run_cmd", {"command": "echo hi | sh"}).decision == Decision.DENY
    assert engine.evaluate("run_cmd", {"command": "powershell -EncodedCommand ZQBjAGgAbwA="}).decision == Decision.DENY
    assert engine.evaluate("run_cmd", {"command": "r\\m -rf ./src"}).decision == Decision.DENY


def test_custom_tool_checker_extensibility(engine: PolicyEngine) -> None:
    engine.register_tool(
        "http_get",
        lambda args: engine.evaluate("run_cmd", {"command": f"echo {args.get('url', '')}"}),
    )
    assert engine.evaluate("http_get", {"url": "https://example.com"}).decision == Decision.ALLOW
    assert engine.evaluate("unknown_tool", {}).decision == Decision.DENY
