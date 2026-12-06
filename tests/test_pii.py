"""Tests for the PII detector (src/mcpwarden_gate/pii.py)."""
import pytest
from mcpwarden_gate import pii


# ---------------------------------------------------------------------------
# scan() — individual pattern tests
# ---------------------------------------------------------------------------

def test_scan_ssn():
    findings = pii.scan("Call me at SSN 123-45-6789 for details.")
    assert len(findings) == 1
    f = findings[0]
    assert f["kind"] == "ssn"
    assert f["match"] == "123-****"


def test_scan_email():
    findings = pii.scan("Contact user@example.com for help.")
    assert any(f["kind"] == "email" for f in findings)
    email_f = next(f for f in findings if f["kind"] == "email")
    assert email_f["match"].startswith("user")
    assert "****" in email_f["match"]


def test_scan_aws_key():
    # 20-char AWS key: AKIA + 16 uppercase alphanumerics
    findings = pii.scan("key=AKIAIOSFODNN7EXAMPLE rest of line")
    assert any(f["kind"] == "aws_key" for f in findings)
    aws_f = next(f for f in findings if f["kind"] == "aws_key")
    assert aws_f["match"] == "AKIA****"


def test_scan_no_pii():
    findings = pii.scan("Hello, world! This is a normal sentence with no sensitive data.")
    assert findings == []


def test_scan_github_token_ghp():
    token = "ghp_" + "A" * 36
    findings = pii.scan(f"token={token}")
    assert any(f["kind"] == "github_token" for f in findings)


def test_scan_github_token_pat():
    token = "github_pat_" + "A" * 82
    findings = pii.scan(f"Authorization: Bearer {token}")
    assert any(f["kind"] == "github_token" for f in findings)


# ---------------------------------------------------------------------------
# Credit card: Luhn validation
# ---------------------------------------------------------------------------

def test_luhn_valid():
    # Visa test number 4111111111111111 passes Luhn
    findings = pii.scan("card: 4111111111111111 end")
    assert any(f["kind"] == "credit_card" for f in findings)


def test_luhn_invalid():
    # 4111111111111112 fails Luhn
    findings = pii.scan("card: 4111111111111112 end")
    assert not any(f["kind"] == "credit_card" for f in findings)


# ---------------------------------------------------------------------------
# scan_arguments() and has_pii()
# ---------------------------------------------------------------------------

def test_scan_arguments_nested():
    args = {
        "user": {
            "id": 42,
            "details": {
                "ssn": "123-45-6789",
                "note": "nothing here",
            },
        }
    }
    findings = pii.scan_arguments(args)
    assert any(f["kind"] == "ssn" for f in findings)


def test_has_pii_true():
    assert pii.has_pii({"field": "user@example.com"}) is True


def test_has_pii_false():
    assert pii.has_pii({"field": "just a normal value", "count": 42}) is False


# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------

def test_redaction_does_not_expose_full_value():
    findings = pii.scan("SSN: 987-65-4321")
    assert len(findings) == 1
    assert "987-65-4321" not in findings[0]["match"]
    assert "****" in findings[0]["match"]
