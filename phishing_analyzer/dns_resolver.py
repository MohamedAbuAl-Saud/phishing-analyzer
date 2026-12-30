import json
from urllib.error import URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

DOH_PROVIDERS = [
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
]

RECORD_TYPES = {"A": 1, "TXT": 16, "MX": 15, "NS": 2}


class DnsError(Exception):
    pass


class Resolver:
    def __init__(self, timeout=8, providers=None):
        self.timeout = timeout
        self.providers = providers or list(DOH_PROVIDERS)
        self.cache = {}

    def query(self, name, record_type="TXT"):
        key = (name.lower().strip("."), record_type)
        if key in self.cache:
            return self.cache[key]
        if record_type not in RECORD_TYPES:
            raise DnsError("unsupported record type: {}".format(record_type))
        last_error = None
        for provider in self.providers:
            url = "{}?{}".format(provider, urlencode({"name": name, "type": record_type}))
            request = Request(url, headers={"Accept": "application/dns-json", "User-Agent": "phishing-analyzer/1.0"})
            try:
                with urlopen(request, timeout=self.timeout) as response:
                    payload = json.loads(response.read().decode("utf-8", "replace"))
            except (URLError, OSError, ValueError) as exc:
                last_error = exc
                continue
            answers = [entry.get("data", "") for entry in payload.get("Answer", []) if entry.get("type") == RECORD_TYPES[record_type]]
            self.cache[key] = answers
            return answers
        raise DnsError("dns lookup failed for {}: {}".format(name, last_error))

    def txt(self, name):
        records = []
        for answer in self.query(name, "TXT"):
            records.append(answer.strip('"').replace('" "', ""))
        return records

    def mx(self, name):
        return self.query(name, "MX")

    def a(self, name):
        return self.query(name, "A")
