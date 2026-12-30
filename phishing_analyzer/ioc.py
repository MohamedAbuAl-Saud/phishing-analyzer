import ipaddress
import re
from urllib.parse import urlsplit

URL_PATTERN = re.compile(r"\b(?:https?|hxxps?|ftp)://[^\s<>\"')\]]+", re.I)
EMAIL_PATTERN = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_PATTERN = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b")
HASH_PATTERNS = {
    "md5": re.compile(r"\b[a-f0-9]{32}\b", re.I),
    "sha1": re.compile(r"\b[a-f0-9]{40}\b", re.I),
    "sha256": re.compile(r"\b[a-f0-9]{64}\b", re.I),
}
DEFANG_MAP = [
    ("hxxps", "https"),
    ("hxxp", "http"),
    ("[.]", "."),
    ("(.)", "."),
    ("{.}", "."),
    ("[dot]", "."),
    ("[at]", "@"),
    ("[:]", ":"),
    ("[/]", "/"),
]
SKIP_DOMAINS = {"example.com", "example.org", "localhost"}


def refang(text):
    value = text
    for source, target in DEFANG_MAP:
        value = value.replace(source, target)
    return value


def is_public_ip(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (address.is_private or address.is_loopback or address.is_link_local or address.is_multicast)


def host_of(url):
    candidate = url if "://" in url else "http://" + url
    try:
        return (urlsplit(candidate).hostname or "").lower()
    except ValueError:
        return ""


def extract(text, links=None):
    links = links or []
    normalized = refang(text or "")
    for link in links:
        normalized += "\n" + refang(link.get("href", ""))
        normalized += "\n" + refang(link.get("text", ""))
    urls = []
    for match in URL_PATTERN.findall(normalized):
        cleaned = match.rstrip(".,;:)]}\"'")
        if cleaned and cleaned not in urls:
            urls.append(cleaned)
    emails = []
    for match in EMAIL_PATTERN.findall(normalized):
        lowered = match.lower().strip(".")
        if lowered not in emails:
            emails.append(lowered)
    ips = []
    for match in IP_PATTERN.findall(normalized):
        if is_public_ip(match) and match not in ips:
            ips.append(match)
    domains = []
    for url in urls:
        host = host_of(url)
        if host and not re.fullmatch(r"[\d.]+", host) and host not in domains:
            domains.append(host)
    for email in emails:
        host = email.split("@", 1)[1]
        if host not in domains:
            domains.append(host)
    for match in DOMAIN_PATTERN.findall(normalized):
        lowered = match.lower().strip(".")
        if lowered in SKIP_DOMAINS:
            continue
        if lowered not in domains and not EMAIL_PATTERN.search(lowered):
            domains.append(lowered)
    hashes = {}
    for name, pattern in HASH_PATTERNS.items():
        found = []
        for match in pattern.findall(normalized):
            lowered = match.lower()
            if lowered not in found:
                found.append(lowered)
        if found:
            hashes[name] = found
    return {
        "urls": urls,
        "emails": emails,
        "ips": ips,
        "domains": sorted(set(domains)),
        "hashes": hashes,
        "counts": {
            "urls": len(urls),
            "emails": len(emails),
            "ips": len(ips),
            "domains": len(set(domains)),
            "hashes": sum(len(value) for value in hashes.values()),
        },
    }
