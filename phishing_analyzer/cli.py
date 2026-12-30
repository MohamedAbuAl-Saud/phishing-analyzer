import argparse
import os
import sys

from . import __version__
from .auth_checks import evaluate as evaluate_auth
from .dns_resolver import DnsError, Resolver
from .eml_parser import parse_eml_file
from .ioc import extract as extract_iocs
from .report import build_report, write_json, write_markdown
from .scoring import evaluate as evaluate_risk


def analyze_file(path, use_dns=True, selector=None, resolver=None):
    parsed = parse_eml_file(path)
    auth = evaluate_auth(parsed, resolver=resolver, use_dns=use_dns, selector=selector)
    iocs = extract_iocs(parsed["body_text"], parsed["links"])
    risk = evaluate_risk(parsed, iocs, auth)
    return build_report(path, parsed, auth, iocs, risk)


def print_summary(report):
    message = report["message"]
    risk = report["risk"]
    auth = report["authentication"]["results"]
    print("file: {}".format(os.path.basename(report["source_file"])))
    print("from: {} <{}>".format(message["from_name"], message["from_address"]))
    print("subject: {}".format(message["subject"]))
    print("auth: spf={} dkim={} dmarc={}".format(auth["spf"]["status"], auth["dkim"]["status"], auth["dmarc"]["status"]))
    print("iocs: urls={} domains={} ips={} hashes={}".format(
        report["indicators"]["counts"]["urls"], report["indicators"]["counts"]["domains"],
        report["indicators"]["counts"]["ips"], report["indicators"]["counts"]["hashes"]))
    print("risk: {}/100 ({})".format(risk["score"], risk["verdict"].upper()))
    for finding in sorted(risk["findings"], key=lambda item: -item["points"]):
        print("  {:<8} +{:<3} {}".format(finding["severity"].upper(), finding["points"], finding["title"]))


def build_parser():
    parser = argparse.ArgumentParser(
        prog="phishing-analyzer",
        description="Parse an .eml file, verify SPF/DKIM/DMARC, extract IOCs and score the phishing risk.",
        epilog='Mohamed Abu Al-Saud Izzat - Telegram @A_Y_TR - © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved.',
    )
    parser.add_argument("--version", action="version", version="phishing-analyzer " + __version__)
    commands = parser.add_subparsers(dest="command", required=True)

    analyze = commands.add_parser("analyze", help="analyze one .eml file")
    analyze.add_argument("file")
    analyze.add_argument("--no-dns", action="store_true", help="skip DNS record lookups")
    analyze.add_argument("--selector", help="DKIM selector to look up in DNS")
    analyze.add_argument("--json-out")
    analyze.add_argument("--md-out")
    analyze.add_argument("--quiet", action="store_true")

    batch = commands.add_parser("batch", help="analyze every .eml file in a directory")
    batch.add_argument("directory")
    batch.add_argument("--no-dns", action="store_true")
    batch.add_argument("--json-out", default="phishing-batch.json")
    return parser


def run(args):
    resolver = Resolver() if not getattr(args, "no_dns", False) else None
    if args.command == "analyze":
        report = analyze_file(args.file, use_dns=not args.no_dns, selector=args.selector, resolver=resolver)
        if args.json_out:
            write_json(report, args.json_out)
        if args.md_out:
            write_markdown(report, args.md_out)
        if not args.quiet:
            print_summary(report)
        return report

    entries = sorted(
        os.path.join(args.directory, name)
        for name in os.listdir(args.directory)
        if name.lower().endswith(".eml")
    )
    results = []
    for path in entries:
        report = analyze_file(path, use_dns=not args.no_dns, resolver=resolver)
        results.append({
            "file": path,
            "subject": report["message"]["subject"],
            "from": report["message"]["from_address"],
            "score": report["risk"]["score"],
            "verdict": report["risk"]["verdict"],
            "findings": [item["id"] for item in report["risk"]["findings"]],
        })
        print_summary(report)
        print("")
    write_json({"tool": "phishing-analyzer", "version": __version__, "results": results}, args.json_out)
    return results


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        run(args)
    except (OSError, DnsError, ValueError) as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
