import hashlib
import re
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime
from html.parser import HTMLParser
from urllib.parse import urlsplit

IP_PATTERN = re.compile(r"\[?(\d{1,3}(?:\.\d{1,3}){3})\]?")
HOST_PATTERN = re.compile(r"(?:from|by|helo=|ehlo=)\s*([a-zA-Z0-9._-]+\.[a-zA-Z]{2,})", re.I)


class LinkExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.forms = []
        self.text_parts = []
        self._anchor = None
        self._form = None

    def handle_starttag(self, tag, attrs):
        attributes = {key.lower(): (value or "") for key, value in attrs}
        if tag == "a":
            self._anchor = {"href": attributes.get("href", ""), "text": ""}
        elif tag == "form":
            self._form = {"action": attributes.get("action", ""), "method": attributes.get("method", "get")}
            self.forms.append(self._form)
        elif tag in ("img", "iframe") and attributes.get("src"):
            self.links.append({"href": attributes["src"], "text": "[{}]".format(tag)})

    def handle_data(self, data):
        self.text_parts.append(data)
        if self._anchor is not None:
            self._anchor["text"] += data

    def handle_endtag(self, tag):
        if tag == "a" and self._anchor is not None:
            self.links.append(self._anchor)
            self._anchor = None
        elif tag == "form":
            self._form = None


def address_pairs(message, header_name):
    raw = message.get_all(header_name, [])
    values = []
    for item in raw:
        for name, address in getaddresses([str(item)]):
            values.append({"name": name.strip(), "address": address.strip().lower()})
    return values


def header_dict(message):
    headers = {}
    for key, value in message.items():
        key = key.lower()
        headers.setdefault(key, []).append(str(value))
    return headers


def received_chain(message):
    hops = []
    for raw in message.get_all("Received", []):
        text = str(raw).replace("\n", " ").replace("\t", " ")
        text = re.sub(r"\s+", " ", text).strip()
        ip_match = IP_PATTERN.search(text)
        host_match = HOST_PATTERN.search(text)
        hops.append({
            "raw": text[:400],
            "ip": ip_match.group(1) if ip_match else "",
            "host": host_match.group(1).lower() if host_match else "",
        })
    return hops


def extract_bodies(message):
    plain = ""
    html = ""
    if message.is_multipart():
        for part in message.walk():
            content_type = part.get_content_type()
            if part.get_content_maintype() == "multipart":
                continue
            if part.get_filename():
                continue
            try:
                payload = part.get_content()
            except (LookupError, ValueError):
                payload = part.get_payload(decode=True) or b""
                payload = payload.decode("utf-8", "replace") if isinstance(payload, bytes) else str(payload)
            if content_type == "text/plain" and not plain:
                plain = payload
            elif content_type == "text/html" and not html:
                html = payload
    else:
        try:
            payload = message.get_content()
        except (LookupError, ValueError):
            payload = message.get_payload(decode=True) or b""
            payload = payload.decode("utf-8", "replace") if isinstance(payload, bytes) else str(payload)
        if message.get_content_type() == "text/html":
            html = payload
        else:
            plain = payload
    return plain, html


def collect_attachments(message):
    attachments = []
    if not message.is_multipart():
        return attachments
    for part in message.walk():
        filename = part.get_filename()
        if not filename:
            continue
        payload = part.get_payload(decode=True) or b""
        attachments.append({
            "filename": filename,
            "content_type": part.get_content_type(),
            "size": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
        })
    return attachments


def html_links(html):
    if not html:
        return [], []
    parser = LinkExtractor()
    try:
        parser.feed(html)
    except Exception:
        return [], []
    return parser.links, parser.forms


def parse_eml_bytes(data):
    message = BytesParser(policy=policy.default).parsebytes(data)
    plain, html = extract_bodies(message)
    links, forms = html_links(html)
    headers = header_dict(message)
    from_pairs = address_pairs(message, "From")
    reply_pairs = address_pairs(message, "Reply-To")
    return_path = address_pairs(message, "Return-Path")
    sent_at = ""
    if message.get("Date"):
        try:
            sent_at = parsedate_to_datetime(str(message.get("Date"))).isoformat()
        except (TypeError, ValueError):
            sent_at = str(message.get("Date"))
    subject = str(message.get("Subject", ""))
    from_address = from_pairs[0]["address"] if from_pairs else ""
    from_domain = from_address.split("@", 1)[1] if "@" in from_address else ""
    return {
        "subject": subject,
        "from": from_pairs[0] if from_pairs else {"name": "", "address": ""},
        "from_domain": from_domain,
        "reply_to": reply_pairs,
        "return_path": return_path,
        "to": address_pairs(message, "To"),
        "cc": address_pairs(message, "Cc"),
        "sent_at": sent_at,
        "message_id": str(message.get("Message-ID", "")),
        "headers": headers,
        "received": received_chain(message),
        "authentication_results": headers.get("authentication-results", []),
        "received_spf": headers.get("received-spf", []),
        "body_text": plain,
        "body_html": html,
        "links": links,
        "forms": forms,
        "attachments": collect_attachments(message),
    }


def parse_eml_file(path):
    with open(path, "rb") as handle:
        return parse_eml_bytes(handle.read())


def url_host(url):
    if "://" not in url:
        url = "http://" + url
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""
