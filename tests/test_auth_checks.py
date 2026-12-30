from pathlib import Path

from phishing_analyzer.auth_checks import dmarc_policy, evaluate, parse_authentication_results, parse_received_spf, verdict
from phishing_analyzer.eml_parser import parse_eml_file

FIXTURES = Path(__file__).parent / "fixtures"


class FakeResolver:
    def __init__(self, records=None):
        self.records = records or {}

    def txt(self, name):
        return self.records.get(name, [])


def test_parse_authentication_results():
    headers = ["mx.google.com; spf=fail smtp.mailfrom=paypa1.top; dkim=none; dmarc=fail header.from=paypa1.top"]
    parsed = parse_authentication_results(headers)
    assert parsed == {"spf": "fail", "dkim": "none", "dmarc": "fail"}


def test_parse_received_spf():
    assert parse_received_spf(["fail (google.com: domain of x does not designate 1.2.3.4)"]) == "fail"
    assert parse_received_spf([]) == ""


def test_verdict_mapping():
    assert verdict("pass") == "pass"
    assert verdict("softfail") == "fail"
    assert verdict("none") == "none"
    assert verdict("") == "unknown"


def test_evaluate_without_dns_uses_headers():
    parsed = parse_eml_file(str(FIXTURES / "phishing-paypal.eml"))
    auth = evaluate(parsed, use_dns=False)
    assert auth["results"]["spf"]["status"] == "fail"
    assert auth["results"]["dmarc"]["status"] == "fail"
    assert auth["results"]["dkim"]["status"] == "none"


def test_evaluate_legit_message():
    parsed = parse_eml_file(str(FIXTURES / "legit-github.eml"))
    auth = evaluate(parsed, use_dns=False)
    assert auth["results"]["spf"]["status"] == "pass"
    assert auth["results"]["dkim"]["status"] == "pass"
    assert auth["results"]["dmarc"]["status"] == "pass"


def test_dns_records_are_collected():
    parsed = parse_eml_file(str(FIXTURES / "legit-github.eml"))
    resolver = FakeResolver({
        "github.com": ["v=spf1 ip4:192.30.252.0/22 include:_spf.github.com -all"],
        "_dmarc.github.com": ["v=DMARC1; p=reject; rua=mailto:dmarc@github.com"],
        "protonmail._domainkey.github.com": ["v=DKIM1; k=rsa; p=MIGfMA0GCSq"],
    })
    auth = evaluate(parsed, resolver=resolver, use_dns=True, selector="protonmail")
    assert auth["records"]["spf"].startswith("v=spf1")
    assert dmarc_policy(auth["records"]["dmarc"]) == "reject"
    assert auth["results"]["dmarc"]["policy"] == "reject"
    assert auth["results"]["dkim"]["record_present"] is True


def test_missing_records_are_reported():
    parsed = parse_eml_file(str(FIXTURES / "legit-github.eml"))
    auth = evaluate(parsed, resolver=FakeResolver({}), use_dns=True)
    assert auth["results"]["spf"]["record_present"] is False
    assert auth["results"]["dmarc"]["record_present"] is False
