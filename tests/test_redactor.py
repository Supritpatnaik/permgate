"""Unit tests for secret detection and masking."""

from __future__ import annotations

from permgate.redactor import SecretRedactor


def test_redacts_common_provider_keys() -> None:
    redactor = SecretRedactor()
    sample = (
        "OPENAI=sk-proj-1234567890abcdefghijklmnop\n"
        "GH=ghp_1234567890abcdefghijklmno\n"
        "AWS=AKIAIOSFODNN7EXAMPLE\n"
        "ANTH=sk-ant-api03-1234567890abcdef\n"
        "AUTH: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc\n"
    )
    out = redactor.redact_text(sample)
    assert "sk-proj-" not in out.text
    assert "ghp_" not in out.text
    assert "AKIAIOSFODNN7EXAMPLE" not in out.text
    assert "sk-ant-" not in out.text
    assert "eyJhbGci" not in out.text
    assert out.count >= 5


def test_redacts_generic_assignments_and_pem() -> None:
    redactor = SecretRedactor()
    sample = (
        "password=supersecretvalue\n"
        "-----BEGIN PRIVATE KEY-----\n"
        "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8=\n"
        "-----END PRIVATE KEY-----\n"
    )
    out = redactor.redact_text(sample)
    assert "supersecretvalue" not in out.text
    assert "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8" not in out.text
    assert out.count == 2


def test_leaves_plain_text_alone() -> None:
    redactor = SecretRedactor()
    plain = "def add(a: int, b: int) -> int:\n    return a + b\n"
    out = redactor.redact_text(plain)
    assert out.text == plain
    assert out.count == 0


def test_redact_value_recursive() -> None:
    redactor = SecretRedactor()
    data = {"cmd": "echo hi", "env": {"token": "ghp_1234567890abcdefghijklmno"}}
    cleaned = redactor.redact_value(data)
    assert cleaned["cmd"] == "echo hi"
    assert "ghp_" not in cleaned["env"]["token"]


def test_disabled_redactor_passes_through() -> None:
    redactor = SecretRedactor(enabled=False)
    text = "ghp_1234567890abcdefghijklmno"
    assert redactor.redact_text(text).text == text
