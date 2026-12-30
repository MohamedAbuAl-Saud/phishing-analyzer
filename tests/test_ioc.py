from phishing_analyzer.ioc import extract, refang


def test_refangs_defanged_text():
    assert refang("hxxp://evil[.]com/a") == "http://evil.com/a"
    assert refang("admin[at]evil[.]com") == "admin@evil.com"


def test_extracts_urls_ips_domains_hashes():
    text = "Go to hxxp://malicious-domain[.]top/login or http://8.8.8.8/x and mail admin@mail-bad.top hash d41d8cd98f00b204e9800998ecf8427e"
    iocs = extract(text)
    assert "http://malicious-domain.top/login" in iocs["urls"]
    assert "8.8.8.8" in iocs["ips"]
    assert "malicious-domain.top" in iocs["domains"]
    assert "admin@mail-bad.top" in iocs["emails"]
    assert iocs["hashes"]["md5"] == ["d41d8cd98f00b204e9800998ecf8427e"]


def test_private_ips_are_ignored():
    iocs = extract("connect to 192.168.1.10 and 127.0.0.1 and 10.0.0.5")
    assert iocs["ips"] == []


def test_links_are_included():
    iocs = extract("see below", [{"href": "https://evil-site.top/x", "text": "click"}])
    assert "https://evil-site.top/x" in iocs["urls"]
    assert "evil-site.top" in iocs["domains"]


def test_counts_match_lists():
    iocs = extract("https://a.top https://b.top admin@c.top")
    assert iocs["counts"]["urls"] == len(iocs["urls"])
    assert iocs["counts"]["domains"] == len(iocs["domains"])
