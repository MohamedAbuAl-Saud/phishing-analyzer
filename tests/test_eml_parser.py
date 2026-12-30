from pathlib import Path

from phishing_analyzer.eml_parser import parse_eml_file, url_host

FIXTURES = Path(__file__).parent / "fixtures"


def test_parses_sender_and_subject():
    parsed = parse_eml_file(str(FIXTURES / "phishing-paypal.eml"))
    assert parsed["from"]["address"] == "billing@paypa1.top"
    assert parsed["from"]["name"] == "paypal"
    assert parsed["from_domain"] == "paypa1.top"
    assert "closed within 24 hours" in parsed["subject"]


def test_extracts_reply_to_and_return_path():
    parsed = parse_eml_file(str(FIXTURES / "phishing-paypal.eml"))
    assert parsed["reply_to"][0]["address"] == "recover@account-review.top"
    assert parsed["return_path"][0]["address"] == "bounce@paypa1.top"


def test_parses_received_chain():
    parsed = parse_eml_file(str(FIXTURES / "phishing-paypal.eml"))
    assert len(parsed["received"]) == 2
    assert parsed["received"][0]["ip"] == "185.234.219.10"
    assert parsed["received"][0]["host"] == "mail.paypa1.top"


def test_extracts_links_and_forms():
    parsed = parse_eml_file(str(FIXTURES / "phishing-paypal.eml"))
    hrefs = [link["href"] for link in parsed["links"]]
    assert "http://185.234.219.10/paypal/login.php" in hrefs
    assert parsed["forms"][0]["action"] == "http://185.234.219.10/collect.php"


def test_collects_attachment_metadata():
    parsed = parse_eml_file(str(FIXTURES / "phishing-paypal.eml"))
    attachment = parsed["attachments"][0]
    assert attachment["filename"] == "invoice_2026.exe"
    assert attachment["size"] > 0
    assert len(attachment["sha256"]) == 64


def test_parses_plain_text_message():
    parsed = parse_eml_file(str(FIXTURES / "legit-github.eml"))
    assert parsed["from_domain"] == "github.com"
    assert "recon-toolkit" in parsed["body_text"]
    assert parsed["attachments"] == []


def test_url_host_handles_scheme_and_bare_host():
    assert url_host("https://Example.COM/path") == "example.com"
    assert url_host("mail.example.com") == "mail.example.com"
