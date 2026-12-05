"""Tests for redact_secrets in mcpwarden_gate.sanitize."""

from mcpwarden_gate.sanitize import redact_secrets


# ---------------------------------------------------------------------------
# Individual pattern tests
# ---------------------------------------------------------------------------

def test_openai_api_key_redacted():
    text = "The key is sk-abcdefghijklmnopqrstuvwxyz123456 and that's it."
    result, count = redact_secrets(text)
    assert "[REDACTED:api-key]" in result
    assert "sk-abcdefghijklmnopqrstuvwxyz123456" not in result
    assert count == 1


def test_anthropic_api_key_redacted():
    text = "Authorization: sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcdefghijk"
    result, count = redact_secrets(text)
    assert "[REDACTED:api-key]" in result
    assert "sk-ant-api03" not in result
    assert count == 1


def test_github_pat_classic_redacted():
    text = "token: ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"
    result, count = redact_secrets(text)
    assert "[REDACTED:github-token]" in result
    assert "ghp_" not in result
    assert count == 1


def test_github_pat_fine_grained_redacted():
    text = "export GH_TOKEN=github_pat_11ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz"
    result, count = redact_secrets(text)
    assert "[REDACTED:github-token]" in result
    assert "github_pat_" not in result
    assert count == 1


def test_aws_access_key_redacted():
    text = "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"
    result, count = redact_secrets(text)
    assert "[REDACTED:aws-key]" in result
    assert "AKIAIOSFODNN7EXAMPLE" not in result
    assert count == 1


def test_credit_card_visa_redacted():
    text = "Card number: 4111111111111111 was charged."
    result, count = redact_secrets(text)
    assert "[REDACTED:card]" in result
    assert "4111111111111111" not in result
    assert count == 1


def test_credit_card_mastercard_redacted():
    text = "Payment with 5500005555555559."
    result, count = redact_secrets(text)
    assert "[REDACTED:card]" in result
    assert "5500005555555559" not in result
    assert count == 1


def test_private_key_block_redacted():
    text = (
        "Here is the key:\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA0Z3VS5JJcds3xHn/ygWep4\n"
        "-----END RSA PRIVATE KEY-----\n"
        "End of message."
    )
    result, count = redact_secrets(text)
    assert "[REDACTED:private-key]" in result
    assert "BEGIN RSA PRIVATE KEY" not in result
    assert count == 1


def test_bearer_token_redacted():
    text = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig"
    result, count = redact_secrets(text)
    assert "Bearer [REDACTED:token]" in result
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in result
    assert count == 1


def test_credential_pattern_api_key_equals_redacted():
    text = "Config: api_key=supersecretvalue12345678901"
    result, count = redact_secrets(text)
    assert "[REDACTED:credential]" in result
    assert "supersecretvalue12345678901" not in result
    assert "api_key=" in result  # prefix preserved
    assert count == 1


def test_credential_pattern_password_colon_redacted():
    text = 'db_password: "averylongandsecretpassword123456"'
    result, count = redact_secrets(text)
    assert "[REDACTED:credential]" in result
    assert "averylongandsecretpassword123456" not in result
    assert count == 1


def test_api_key_in_json_value_redacted():
    text = '{"api_key": "sk-abcdefghijklmnopqrstuvwxyz123456", "model": "gpt-4"}'
    result, count = redact_secrets(text)
    assert "sk-abcdefghijklmnopqrstuvwxyz123456" not in result
    assert count >= 1


# ---------------------------------------------------------------------------
# Negative / no-false-positive tests
# ---------------------------------------------------------------------------

def test_normal_text_not_redacted():
    text = "The quick brown fox jumps over the lazy dog. No secrets here."
    result, count = redact_secrets(text)
    assert result is text  # same object returned when no match
    assert count == 0


def test_short_sk_prefix_not_redacted():
    # sk- followed by fewer than 20 chars should not match
    text = "Error code: sk-short"
    result, count = redact_secrets(text)
    assert count == 0
    assert result is text


def test_empty_string_returns_empty():
    result, count = redact_secrets("")
    assert result == ""
    assert count == 0


# ---------------------------------------------------------------------------
# Multi-secret and edge cases
# ---------------------------------------------------------------------------

def test_multiple_secrets_all_redacted():
    text = (
        "API key: sk-abcdefghijklmnopqrstuvwxyz123456\n"
        "GitHub token: ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij\n"
        "AWS: AKIAIOSFODNN7EXAMPLE\n"
    )
    result, count = redact_secrets(text)
    assert "[REDACTED:api-key]" in result
    assert "[REDACTED:github-token]" in result
    assert "[REDACTED:aws-key]" in result
    assert count == 3


def test_aws_secret_access_key_redacted():
    text = 'AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'
    out, n = redact_secrets(text)
    assert n == 1
    assert 'wJalrXUtnFEMI' not in out
    assert '[REDACTED:aws-secret]' in out


def test_aws_key_id_still_redacted():
    text = 'export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE'
    out, n = redact_secrets(text)
    assert n == 1
    assert 'AKIAIOSFODNN7EXAMPLE' not in out


def test_very_long_text_no_crash():
    # Build a text just over 1 MB with a secret near the start
    secret = "sk-abcdefghijklmnopqrstuvwxyz123456"
    padding = "x" * (1024 * 1024 + 100)
    text = f"Key={secret} " + padding
    result, count = redact_secrets(text)
    # The secret is within the first 1 MB, so it should be redacted
    assert count == 1
    assert secret not in result[:1024 * 1024]
