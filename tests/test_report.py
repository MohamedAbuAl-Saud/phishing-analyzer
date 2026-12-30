import json
from pathlib import Path

from phishing_analyzer.auth_checks import evaluate as evaluate_auth
from phishing_analyzer.eml_parser import parse_eml_file
from phishing_analyzer.ioc import extract as extract_iocs
from phishing_analyzer.report import build_report, write_json, write_markdown
from phishing_analyzer.scoring import evaluate

FIXTURES = Path(__file__).parent / "fixtures"


def sample_report():
    path = str(FIXTURES / "phishing-paypal.eml")
    parsed = parse_eml_file(path)
    auth = evaluate_auth(parsed, use_dns=False)
    iocs = extract_iocs(parsed["body_text"], parsed["links"])
    risk = evaluate(parsed, iocs, auth)
    return build_report(path, parsed, auth, iocs, risk)


def test_report_contains_message_and_risk():
    report = sample_report()
    assert report["tool"] == "phishing-analyzer"
    assert report["message"]["from_domain"] == "paypa1.top"
    assert report["risk"]["score"] > 0
    assert report["authentication"]["results"]["spf"]["status"] == "fail"


def test_write_json_round_trip(tmp_path):
    target = tmp_path / "out" / "report.json"
    write_json(sample_report(), str(target))
    loaded = json.loads(target.read_text(encoding="utf-8"))
    assert loaded["risk"]["verdict"] == "critical"


def test_write_markdown_contains_sections(tmp_path):
    target = tmp_path / "report.md"
    write_markdown(sample_report(), str(target))
    text = target.read_text(encoding="utf-8")
    assert "# Phishing analysis" in text
    assert "## Authentication" in text
    assert "## Indicators of compromise" in text
    assert "185.234.219.10" in text
    assert "CRITICAL" in text or "critical" in text
