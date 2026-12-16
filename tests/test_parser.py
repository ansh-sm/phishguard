"""
Unit tests for EmlParser and Email Models.
"""

from pathlib import Path
import pytest
from phishguard.parser.eml_parser import EmlParser
from phishguard.models.email import EmailMetadata


@pytest.fixture
def parser() -> EmlParser:
    return EmlParser()


@pytest.fixture
def samples_dir() -> Path:
    return Path(__file__).parent.parent / "samples"


def test_parse_phishing_account_alert(parser: EmlParser, samples_dir: Path):
    eml_file = samples_dir / "phishing_account_alert.eml"
    assert eml_file.exists()

    parsed = parser.parse_file(eml_file)

    # Check top-level metadata
    assert "PayPal Security Support" in parsed.metadata.from_name
    assert parsed.metadata.from_email == "security-alerts@paypa1-update.com"
    assert parsed.metadata.from_domain == "paypa1-update.com"
    assert parsed.metadata.reply_to_email == "credential-collector@stealer-domain.xyz"
    assert parsed.metadata.reply_to_domain == "stealer-domain.xyz"
    assert "URGENT" in parsed.metadata.subject

    # Check authentication and received headers
    assert len(parsed.received_headers) == 2
    assert len(parsed.auth_results_headers) >= 1

    # Check body parts
    assert "PayPal" in parsed.plain_body
    assert "verify-identity" in parsed.plain_body
    assert "<!DOCTYPE html>" in parsed.html_body
    assert "paypa1-update.com" in parsed.file_sha256 or len(parsed.file_sha256) == 64


def test_parse_benign_newsletter(parser: EmlParser, samples_dir: Path):
    eml_file = samples_dir / "benign_newsletter.eml"
    assert eml_file.exists()

    parsed = parser.parse_file(eml_file)

    assert parsed.metadata.from_domain == "techdigest.com"
    assert parsed.metadata.reply_to_domain == "techdigest.com"
    assert "Issue #142" in parsed.metadata.subject
    assert len(parsed.received_headers) == 1
    assert "unsubscribe" in parsed.plain_body.lower()


def test_nested_message_is_not_duplicated_in_parent(parser):
    from email.message import EmailMessage

    inner = EmailMessage()
    inner.set_content("Nested unique body")
    outer = EmailMessage()
    outer.set_content("Outer body")
    outer.add_attachment(inner)
    parsed = parser.parse_bytes(outer.as_bytes())
    assert "Nested unique body" not in parsed.plain_body
    assert len(parsed.nested_messages) == 1
    assert "Nested unique body" in parsed.nested_messages[0].plain_body


def test_mime_part_and_size_limits(parser, monkeypatch):
    from email.message import EmailMessage
    import phishguard.parser.eml_parser as module

    msg = EmailMessage()
    msg.set_content("Body")
    msg.add_attachment(b"data", maintype="application", subtype="octet-stream", filename="a.bin")
    monkeypatch.setattr(module, "MAX_MIME_PARTS", 2)
    with pytest.raises(ValueError, match="part limit"):
        parser.parse_bytes(msg.as_bytes())
    monkeypatch.setattr(module, "MAX_MESSAGE_BYTES", 3)
    with pytest.raises(ValueError, match="exceeds"):
        parser.parse_bytes(b"1234")


def test_mime_depth_limit(parser, monkeypatch):
    from email.message import EmailMessage
    import phishguard.parser.eml_parser as module

    inner = EmailMessage()
    inner.set_content("Inner")
    outer = EmailMessage()
    outer.set_content("Outer")
    outer.add_attachment(inner)
    monkeypatch.setattr(module, "MAX_MIME_DEPTH", 1)
    with pytest.raises(ValueError, match="nesting limit"):
        parser.parse_bytes(outer.as_bytes())
