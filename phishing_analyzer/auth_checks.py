import re

from .dns_resolver import DnsError

AUTH_TOKEN = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-zA-Z]+)", re.I)
SPF_STATUS = re.compile(r"\b(pass|fail|softfail|neutral|none|permerror|temperror)\b", re.I)

PASSING = {"pass"}
FAILING = {"fail", "softfail", "permerror"}


def parse_authentication_results(headers):
    parsed = {"spf": "", "dkim": "", "dmarc": ""}
    for raw in headers:
        for token, value in AUTH_TOKEN.findall(raw):
            key = token.lower()
            if not parsed[key]:
                parsed[key] = value.lower()
    return parsed


def parse_received_spf(headers):
    for raw in headers:
        match = SPF_STATUS.search(raw)
        if match:
            return match.group(1).lower()
    return ""


def find_record(records, prefix):
    for record in records:
        if record.lower().startswith(prefix):
            return record
    return ""


def spf_record(domain, resolver):
    return find_record(resolver.txt(domain), "v=spf1")


def dmarc_record(domain, resolver):
    return find_record(resolver.txt("_dmarc." + domain), "v=dmarc1")


def dmarc_policy(record):
    match = re.search(r"\bp\s*=\s*(none|quarantine|reject)", record, re.I)
    return match.group(1).lower() if match else ""


def dkim_record(domain, selector, resolver):
    records = resolver.txt("{}._domainkey.{}".format(selector, domain))
    return find_record(records, "v=dkim1") or find_record(records, "p=")


def verdict(status):
    if status in PASSING:
        return "pass"
    if status in FAILING:
        return "fail"
    if status in ("none", "neutral"):
        return "none"
    return "unknown"


def evaluate(parsed, resolver=None, use_dns=True, selector=None):
    auth = parse_authentication_results(parsed["authentication_results"])
    received_spf = parse_received_spf(parsed["received_spf"])
    domain = parsed["from_domain"]
    results = {}

    spf_header = auth["spf"] or received_spf
    results["spf"] = {
        "status": verdict(spf_header),
        "source": "Authentication-Results" if auth["spf"] else ("Received-SPF" if received_spf else "missing"),
        "detail": "header reports spf={}".format(spf_header or "absent"),
    }

    results["dkim"] = {
        "status": verdict(auth["dkim"]),
        "source": "Authentication-Results" if auth["dkim"] else "missing",
        "detail": "header reports dkim={}".format(auth["dkim"] or "absent"),
    }

    results["dmarc"] = {
        "status": verdict(auth["dmarc"]),
        "source": "Authentication-Results" if auth["dmarc"] else "missing",
        "detail": "header reports dmarc={}".format(auth["dmarc"] or "absent"),
    }

    records = {"spf": "", "dmarc": "", "dkim": ""}
    if use_dns and resolver is not None and domain:
        try:
            records["spf"] = spf_record(domain, resolver)
        except DnsError as exc:
            records["spf"] = ""
            results["spf"]["dns_error"] = str(exc)
        try:
            records["dmarc"] = dmarc_record(domain, resolver)
        except DnsError as exc:
            records["dmarc"] = ""
            results["dmarc"]["dns_error"] = str(exc)
        if selector:
            try:
                records["dkim"] = dkim_record(domain, selector, resolver)
            except DnsError:
                records["dkim"] = ""
        results["dmarc"]["policy"] = dmarc_policy(records["dmarc"]) if records["dmarc"] else ""
        results["spf"]["record_present"] = bool(records["spf"])
        results["dmarc"]["record_present"] = bool(records["dmarc"])
        results["dkim"]["record_present"] = bool(records["dkim"])
    return {"results": results, "records": records, "domain": domain}
