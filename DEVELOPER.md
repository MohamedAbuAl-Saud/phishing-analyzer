# Developer guide

How phishing-analyzer works, file by file, and how to add a rule or an indicator type.

## Flow

You point the tool at a raw `.eml`. It parses the message into headers, bodies and attachments, queries DNS for the sender domain's records, extracts every indicator, then applies seventeen weighted rules and produces a score out of 100 with a verdict.

## Files

### `phishing_analyzer/eml_parser.py`

Uses the standard `email` library. It returns sender, reply-to and return-path as name and address pairs, the `Received` chain with each hop's IP and host, the plain text and HTML bodies, the links and forms found in the HTML, and attachment metadata with a SHA-256 hash. `LinkExtractor` is the HTML parser that keeps the visible link text next to the destination, which is what makes the anchor mismatch rule possible.

### `phishing_analyzer/dns_resolver.py`

DNS over HTTPS against Cloudflare and Google, because plain UDP 53 is blocked on many networks. Results are cached per process and the second provider is tried when the first fails.

### `phishing_analyzer/auth_checks.py`

Reads `Authentication-Results` and `Received-SPF` for the SPF, DKIM and DMARC verdicts the receiving server recorded, then looks up the domain's SPF record, its `_dmarc` policy and, when a selector is given, the DKIM public key. Every result is normalised to `pass`, `fail`, `none` or `unknown` with its source.

### `phishing_analyzer/ioc.py`

Refangs the text first (`hxxp`, `[.]`, `[at]`) because that is how phishing kits evade filters, then extracts URLs, domains, public IP addresses, email addresses and MD5/SHA-1/SHA-256 hashes. Private and loopback addresses are dropped because they are not real indicators.

### `phishing_analyzer/scoring.py`

The rule table lives in `WEIGHTS`: every rule has a stable id, a weight and a severity. `evaluate` walks the message, the indicators and the authentication results, adds a finding for each rule that fires, caps the total at 100, and maps the score to a verdict band. `lookalike_brand` compares the registrable label of each domain with known brands using Levenshtein distance.

### `phishing_analyzer/report.py`

Builds the JSON report and the Markdown report: risk table ordered by points, message table, authentication table, and indicator lists.

### `phishing_analyzer/cli.py`

`analyze` for one file and `batch` for a directory. It prints a short console summary (score and the rules that fired) and writes the reports when asked.

### `tests/`

Two real sample messages in `fixtures`: an obvious phishing sample (lookalike domain, failed SPF, executable attachment, external form) and a legitimate GitHub notification. The tests assert the first scores critical and the second scores low, cover each module, and use a fake resolver so DNS never runs during tests.

## Adding a rule

1. Add the id, weight and severity to `WEIGHTS` in `scoring.py`.
2. Write the condition inside `evaluate` and call `add(findings, "your-id", ...)`.
3. Add a test in `tests/test_scoring.py` that builds the case.
4. Add the rule to the table in the README.

## Adding an indicator type

Open `ioc.py`, add the regex at the top, then include it in the dictionary returned by `extract` with its count. The report picks it up automatically.
