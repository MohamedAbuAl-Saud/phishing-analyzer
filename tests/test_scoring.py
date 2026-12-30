from pathlib import Path

from phishing_analyzer.auth_checks import evaluate as evaluate_auth
from phishing_analyzer.eml_parser import parse_eml_file
from phishing_analyzer.ioc import extract as extract_iocs
from phishing_analyzer.scoring import evaluate, levenshtein, lookalike_brand, verdict_for

FIXTURES = Path(__file__).parent / "fixtures"


def analyze(path):
    parsed = parse_eml_file(path)
    auth = evaluate_auth(parsed, use_dns=False)
    iocs = extract_iocs(parsed["body_text"], parsed["links"])
    return parsed, iocs, evaluate(parsed, iocs, auth)


def test_levenshtein_distance():
    assert levenshtein("paypa1", "paypal") == 1
    assert levenshtein("google", "google") == 0
    assert levenshtein("", "abc") == 3


def test_lookalike_brand_detection():
    assert lookalike_brand("paypa1.top") == "paypal"
    assert lookalike_brand("github.com") == ""
    assert lookalike_brand("paypal-secure.top") == "paypal"


def test_verdict_bands():
    assert verdict_for(0) == "low"
    assert verdict_for(25) == "medium"
    assert verdict_for(50) == "high"
    assert verdict_for(90) == "critical"


def test_phishing_fixture_scores_high():
    parsed, iocs, risk = analyze(str(FIXTURES / "phishing-paypal.eml"))
    ids = {item["id"] for item in risk["findings"]}
    assert risk["score"] >= 70
    assert risk["verdict"] == "critical"
    assert "auth-spf-fail" in ids
    assert "lookalike-domain" in ids
    assert "reply-to-mismatch" in ids
    assert "anchor-text-mismatch" in ids
    assert "executable-attachment" in ids
    assert "external-form" in ids
    assert "urgency-language" in ids


def test_legit_fixture_scores_low():
    parsed, iocs, risk = analyze(str(FIXTURES / "legit-github.eml"))
    assert risk["score"] < 20
    assert risk["verdict"] == "low"
    assert all(item["id"] not in ("auth-spf-fail", "lookalike-domain") for item in risk["findings"])


def test_score_is_capped_at_100():
    parsed, iocs, risk = analyze(str(FIXTURES / "phishing-paypal.eml"))
    assert risk["score"] <= 100
    assert risk["rules_total"] == 17
    assert risk["rules_triggered"] == len(risk["findings"])
