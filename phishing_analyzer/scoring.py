import re

from .eml_parser import url_host

SUSPICIOUS_TLDS = {".zip", ".mov", ".top", ".xyz", ".click", ".link", ".work", ".support", ".rest", ".live", ".icu", ".buzz", ".monster", ".quest", ".cam"}
SHORTENERS = {"bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly", "t.ly"}
BRANDS = ["paypal", "microsoft", "google", "apple", "amazon", "netflix", "facebook", "instagram", "whatsapp", "binance", "coinbase", "docusign", "dropbox", "linkedin", "outlook", "office365", "steam", "vercel", "github", "tryhackme"]
URGENCY_WORDS = ["urgent", "immediately", "within 24 hours", "within 48 hours", "suspended", "unusual activity", "final notice", "act now", "expires today", "limited time", "account will be closed", "last warning"]
CREDENTIAL_WORDS = ["password", "login", "log in", "sign in", "verify your", "confirm your", "billing", "payment method", "wallet", "seed phrase", "one-time code", "otp", "card number", "security code"]
EXECUTABLE_EXTENSIONS = {".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".com", ".pif", ".jar", ".iso", ".lnk", ".hta", ".ps1", ".msi"}

WEIGHTS = {
    "auth-spf-fail": (18, "high"),
    "auth-dkim-fail": (12, "medium"),
    "auth-dmarc-fail": (15, "high"),
    "auth-dmarc-missing": (6, "low"),
    "reply-to-mismatch": (12, "medium"),
    "return-path-mismatch": (8, "low"),
    "display-name-spoof": (10, "medium"),
    "lookalike-domain": (20, "high"),
    "punycode-domain": (15, "medium"),
    "ip-literal-url": (12, "medium"),
    "url-shortener": (8, "low"),
    "suspicious-tld": (6, "low"),
    "anchor-text-mismatch": (10, "medium"),
    "urgency-language": (5, "low"),
    "credential-request": (8, "medium"),
    "executable-attachment": (15, "high"),
    "external-form": (10, "medium"),
}


def levenshtein(first, second):
    if first == second:
        return 0
    if not first:
        return len(second)
    if not second:
        return len(first)
    previous = list(range(len(second) + 1))
    for i, left in enumerate(first, start=1):
        current = [i]
        for j, right in enumerate(second, start=1):
            cost = 0 if left == right else 1
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost))
        previous = current
    return previous[-1]


def registrable_label(domain):
    parts = [part for part in domain.lower().strip(".").split(".") if part]
    if len(parts) >= 2:
        return parts[-2]
    return parts[0] if parts else ""


def lookalike_brand(domain):
    label = registrable_label(domain)
    if not label:
        return ""
    if label in BRANDS:
        return ""
    for brand in BRANDS:
        if len(brand) < 5:
            continue
        if levenshtein(label, brand) <= 2 or (brand in label and label != brand):
            return brand
    return ""


def add(findings, rule, title, detail, evidence):
    points, severity = WEIGHTS[rule]
    findings.append({
        "id": rule,
        "severity": severity,
        "points": points,
        "title": title,
        "detail": detail,
        "evidence": evidence,
    })


def verdict_for(score):
    if score >= 70:
        return "critical"
    if score >= 45:
        return "high"
    if score >= 20:
        return "medium"
    return "low"


def evaluate(parsed, iocs, auth):
    findings = []
    results = auth["results"]
    domain = parsed["from_domain"]
    body = (parsed["body_text"] or "") + "\n" + re.sub(r"<[^>]+>", " ", parsed["body_html"] or "")
    body_lower = body.lower()

    if results["spf"]["status"] == "fail":
        add(findings, "auth-spf-fail", "SPF failed for the sending domain",
            "The receiving server recorded an SPF failure, so the message was not sent by an authorized host for that domain.",
            results["spf"]["detail"])
    if results["dkim"]["status"] == "fail":
        add(findings, "auth-dkim-fail", "DKIM signature did not validate",
            "A failed DKIM check means the message body or headers were altered or signed by an unknown key.",
            results["dkim"]["detail"])
    if results["dmarc"]["status"] == "fail":
        add(findings, "auth-dmarc-fail", "DMARC alignment failed",
            "The message failed DMARC, so it does not pass the domain owner's published policy.",
            results["dmarc"]["detail"])
    if results["dmarc"]["status"] in ("none", "unknown") and not auth["records"].get("dmarc"):
        add(findings, "auth-dmarc-missing", "Sender domain publishes no DMARC policy",
            "Without a DMARC record the domain cannot tell receivers to reject forged mail from it.",
            "no v=DMARC1 record for {}".format(domain or "unknown domain"))

    reply_domains = [item["address"].split("@")[1] for item in parsed["reply_to"] if "@" in item["address"]]
    for reply_domain in reply_domains:
        if domain and reply_domain and reply_domain != domain:
            add(findings, "reply-to-mismatch", "Reply-To points at a different domain",
                "A Reply-To on another domain sends the answer to the attacker while the visible sender looks legitimate.",
                "From {} but Reply-To {}".format(domain, reply_domain))
            break

    for item in parsed["return_path"]:
        if "@" in item["address"]:
            bounce_domain = item["address"].split("@")[1]
            if domain and bounce_domain and bounce_domain != domain:
                add(findings, "return-path-mismatch", "Return-Path differs from the From domain",
                    "A mismatched bounce address is common in spoofed and bulk phishing mail.",
                    "From {} but Return-Path {}".format(domain, bounce_domain))

    display_name = parsed["from"]["name"].lower()
    embedded = re.findall(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}", display_name)
    if embedded and domain and not any(address.endswith("@" + domain) for address in embedded):
        add(findings, "display-name-spoof", "Display name contains a different address",
            "The name shown in the mail client carries an address that does not match the real sender.",
            "display name {} vs sender {}".format(display_name[:80], parsed["from"]["address"]))
    elif display_name in BRANDS and domain and registrable_label(domain) != display_name:
        add(findings, "display-name-spoof", "Brand name shown but sent from another domain",
            "The display name claims a brand while the message comes from an unrelated domain.",
            "display name {} vs sender {}".format(display_name, parsed["from"]["address"]))

    sender_domains = [domain] + [item["address"].split("@")[1] for item in parsed["reply_to"] if "@" in item["address"]]
    candidate_domains = list(dict.fromkeys([item for item in sender_domains if item] + list(iocs["domains"])))

    for candidate in candidate_domains:
        brand = lookalike_brand(candidate)
        if brand:
            add(findings, "lookalike-domain", "Lookalike domain of {}".format(brand),
                "The domain is one or two edits away from a well known brand, the classic typosquat pattern.",
                candidate)
            break

    for candidate in candidate_domains:
        if candidate.startswith("xn--") or ".xn--" in candidate:
            add(findings, "punycode-domain", "Punycode domain in the message",
                "Punycode can render as a familiar looking domain using characters from another alphabet.",
                candidate)
            break

    for url in iocs["urls"]:
        host = url_host(url)
        if re.fullmatch(r"[\d.]+", host or ""):
            add(findings, "ip-literal-url", "Link points at a raw IP address",
                "Legitimate services almost never link to a bare IP address; phishing kits often do.",
                url)
            break

    for url in iocs["urls"]:
        host = url_host(url)
        if host in SHORTENERS:
            add(findings, "url-shortener", "Link is behind a URL shortener",
                "A shortener hides the real destination from the reader and from simple link previews.",
                url)
            break

    for candidate in candidate_domains:
        for tld in SUSPICIOUS_TLDS:
            if candidate.endswith(tld):
                add(findings, "suspicious-tld", "Domain uses a TLD often abused for phishing",
                    "Cheap or free TLDs are heavily used in throwaway phishing infrastructure.",
                    candidate)
                break
        else:
            continue
        break

    for link in parsed["links"]:
        href = link.get("href", "")
        text = (link.get("text") or "").strip()
        href_host = url_host(href)
        text_host = url_host(text) if re.search(r"[a-z0-9-]+\.[a-z]{2,}", text, re.I) else ""
        if href_host and text_host and text_host != href_host:
            add(findings, "anchor-text-mismatch", "Visible link text shows a different site",
                "The text of the link displays one domain while the click goes to another.",
                "text {} -> href {}".format(text_host, href_host))
            break

    urgent_hits = [word for word in URGENCY_WORDS if word in body_lower]
    if urgent_hits:
        add(findings, "urgency-language", "Message uses urgency pressure",
            "Deadlines and threat language push the reader to act before checking.",
            ", ".join(urgent_hits[:4]))

    credential_hits = [word for word in CREDENTIAL_WORDS if word in body_lower]
    if credential_hits:
        add(findings, "credential-request", "Message asks for credentials or payment data",
            "Requests for passwords, codes or card data by email are the core of credential phishing.",
            ", ".join(credential_hits[:4]))

    for attachment in parsed["attachments"]:
        name = attachment["filename"].lower()
        for extension in EXECUTABLE_EXTENSIONS:
            if name.endswith(extension):
                add(findings, "executable-attachment", "Attachment is an executable or script",
                    "Executable attachments are the standard delivery for malware and infostealers.",
                    "{} ({}, {} bytes)".format(attachment["filename"], attachment["content_type"], attachment["size"]))
                break

    for form in parsed["forms"]:
        action = form.get("action", "")
        action_host = url_host(action)
        if action_host and domain and action_host != domain:
            add(findings, "external-form", "HTML form posts to an external domain",
                "A form inside the mail that submits credentials to another host is a credential harvesting page.",
                "action {}".format(action_host))
            break

    score = min(100, sum(item["points"] for item in findings))
    return {
        "score": score,
        "verdict": verdict_for(score),
        "findings": findings,
        "rules_triggered": len(findings),
        "rules_total": len(WEIGHTS),
    }
