import json
import os
from datetime import datetime, timezone

from . import __version__

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def message_summary(parsed):
    return {
        "subject": parsed["subject"],
        "from_name": parsed["from"]["name"],
        "from_address": parsed["from"]["address"],
        "from_domain": parsed["from_domain"],
        "reply_to": [item["address"] for item in parsed["reply_to"]],
        "return_path": [item["address"] for item in parsed["return_path"]],
        "to": [item["address"] for item in parsed["to"]],
        "sent_at": parsed["sent_at"],
        "message_id": parsed["message_id"],
        "received_hops": len(parsed["received"]),
        "link_count": len(parsed["links"]),
        "attachments": parsed["attachments"],
    }


def build_report(source, parsed, auth, iocs, risk, started_at=None):
    return {
        "tool": "phishing-analyzer",
        "version": __version__,
        "generated_at": (started_at or datetime.now(timezone.utc)).isoformat(),
        "source_file": source,
        "message": message_summary(parsed),
        "authentication": auth,
        "indicators": iocs,
        "risk": risk,
    }


def write_json(report, path):
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    return path


def auth_table(auth):
    lines = ["| Check | Status | Source | Detail |", "| --- | --- | --- | --- |"]
    for name in ("spf", "dkim", "dmarc"):
        result = auth["results"][name]
        detail = result.get("detail", "")
        if result.get("policy"):
            detail += " (policy p={})".format(result["policy"])
        if result.get("record_present") is False:
            detail += "; no DNS record published"
        lines.append("| {} | {} | {} | {} |".format(name.upper(), result["status"], result["source"], detail))
    lines.append("")
    return lines


def indicator_section(iocs):
    lines = ["## Indicators of compromise", ""]
    for label, key in (("URLs", "urls"), ("Domains", "domains"), ("IP addresses", "ips"), ("Email addresses", "emails")):
        values = iocs.get(key) or []
        lines.append("**{}** ({})".format(label, len(values)))
        lines.append("")
        if values:
            for value in values[:25]:
                lines.append("- `{}`".format(value))
            if len(values) > 25:
                lines.append("- ... {} more".format(len(values) - 25))
        else:
            lines.append("- none")
        lines.append("")
    hashes = iocs.get("hashes") or {}
    lines.append("**File hashes** ({})".format(sum(len(value) for value in hashes.values())))
    lines.append("")
    if hashes:
        for name, values in hashes.items():
            for value in values:
                lines.append("- {} `{}`".format(name, value))
    else:
        lines.append("- none")
    lines.append("")
    return lines


def write_markdown(report, path):
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    message = report["message"]
    risk = report["risk"]
    lines = [
        "# Phishing analysis: {}".format(message["subject"] or report["source_file"]),
        "",
        "Source file: `{}`".format(report["source_file"]),
        "",
        "Generated {} by {} {}".format(report["generated_at"], report["tool"], report["version"]),
        "",
        "## Risk",
        "",
        "**Score {} / 100, verdict {}** ({} of {} rules triggered)".format(
            risk["score"], risk["verdict"].upper(), risk["rules_triggered"], risk["rules_total"]),
        "",
        "| Severity | Finding | Points | Evidence |",
        "| --- | --- | --- | --- |",
    ]
    ordered = sorted(risk["findings"], key=lambda item: -item["points"])
    for finding in ordered:
        lines.append("| {} | {} | {} | {} |".format(
            finding["severity"].upper(), finding["title"], finding["points"],
            str(finding["evidence"]).replace("|", "\\|")[:120]))
    if not ordered:
        lines.append("| - | No rule triggered | 0 | - |")
    lines.extend([
        "",
        "## Message",
        "",
        "| Field | Value |",
        "| --- | --- |",
        "| From | {} <{}> |".format(message["from_name"], message["from_address"]),
        "| Reply-To | {} |".format(", ".join(message["reply_to"]) or "-"),
        "| Return-Path | {} |".format(", ".join(message["return_path"]) or "-"),
        "| To | {} |".format(", ".join(message["to"]) or "-"),
        "| Date | {} |".format(message["sent_at"] or "-"),
        "| Message-ID | {} |".format(message["message_id"] or "-"),
        "| Received hops | {} |".format(message["received_hops"]),
        "| Links | {} |".format(message["link_count"]),
        "| Attachments | {} |".format(len(message["attachments"])),
        "",
        "## Authentication",
        "",
    ])
    lines.extend(auth_table(report["authentication"]))
    lines.extend(indicator_section(report["indicators"]))
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines).rstrip() + "\n")
    return path
