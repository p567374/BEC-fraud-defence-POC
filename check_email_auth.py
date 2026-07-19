#!/usr/bin/env python3
"""
check_email_auth.py

Checks a domain's email authentication configuration (SPF, DKIM, DMARC) —
the DNS-level controls that make it hard for an attacker to send email that
appears to come from your domain. This is the single highest-leverage
technical control against Business Email Compromise (BEC) for a small
business, and it maps directly to NCSC email security guidance and the
Cyber Essentials "secure configuration" control.

Usage:
    python check_email_auth.py --domains-file config/domains.txt --output report.md
"""

import argparse
import re
from pathlib import Path

import dns.resolver

# Common DKIM selectors used by mainstream email/marketing platforms.
# DKIM has no fixed DNS location (unlike SPF/DMARC) — the selector is chosen
# by whoever configured the sending platform. This is a best-effort check;
# for a definitive answer, check your email provider's setup documentation
# for the exact selector they issued you.
COMMON_DKIM_SELECTORS = [
    "default", "google", "selector1", "selector2",  # Microsoft 365
    "mail", "smtp", "k1", "s1", "s2",
]


def query_txt(name: str) -> list:
    """Return all TXT record strings for a DNS name, or [] if none exist."""
    try:
        answers = dns.resolver.resolve(name, "TXT")
        return ["".join(r.strings[i].decode() for i in range(len(r.strings))) if hasattr(r, "strings") else str(r) for r in answers]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []
    except Exception:
        return []


def check_spf(domain: str) -> dict:
    records = [r for r in query_txt(domain) if r.startswith("v=spf1")]
    if not records:
        return {"status": "FAIL", "detail": "No SPF record found.", "record": None}

    record = records[0]
    if "-all" in record:
        strength = "PASS"
        detail = "SPF present with hard fail (-all) — strongest setting."
    elif "~all" in record:
        strength = "WARN"
        detail = "SPF present with soft fail (~all) — spoofed mail is flagged but not rejected."
    elif "?all" in record:
        strength = "FAIL"
        detail = "SPF present but set to neutral (?all) — provides no real protection."
    elif "all" not in record:
        strength = "WARN"
        detail = "SPF present but uses 'include' mechanisms only, no explicit 'all' — check the included policy directly."
    else:
        strength = "WARN"
        detail = "SPF present but no explicit 'all' mechanism found — review manually."

    return {"status": strength, "detail": detail, "record": record}


def check_dmarc(domain: str) -> dict:
    records = [r for r in query_txt(f"_dmarc.{domain}") if r.startswith("v=DMARC1")]
    if not records:
        return {"status": "FAIL", "detail": "No DMARC record found — spoofed mail has no enforcement policy.", "record": None}

    record = records[0]
    policy_match = re.search(r"p=(\w+)", record)
    policy = policy_match.group(1) if policy_match else "unknown"

    if policy == "reject":
        strength, detail = "PASS", "DMARC present with p=reject — strongest enforcement."
    elif policy == "quarantine":
        strength, detail = "WARN", "DMARC present with p=quarantine — spoofed mail goes to spam, not blocked outright."
    elif policy == "none":
        strength, detail = "FAIL", "DMARC present but p=none — monitoring only, provides no enforcement."
    else:
        strength, detail = "WARN", f"DMARC present with unrecognized policy '{policy}'."

    rua_present = "rua=" in record
    if not rua_present:
        detail += " No aggregate report address (rua=) configured — you won't see who is spoofing your domain."

    return {"status": strength, "detail": detail, "record": record}


def check_dkim(domain: str) -> dict:
    found_selectors = []
    for selector in COMMON_DKIM_SELECTORS:
        records = query_txt(f"{selector}._domainkey.{domain}")
        if any("v=DKIM1" in r or "p=" in r for r in records):
            found_selectors.append(selector)

    if found_selectors:
        return {
            "status": "PASS",
            "detail": f"DKIM record(s) found for selector(s): {', '.join(found_selectors)}.",
            "record": None,
        }
    return {
        "status": "WARN",
        "detail": (
            "No DKIM record found under common selectors. This is a best-effort "
            "check — confirm the exact selector with your email provider "
            "(Microsoft 365, Google Workspace, etc.) before treating this as a failure."
        ),
        "record": None,
    }


def check_domain(domain: str) -> dict:
    return {
        "domain": domain,
        "spf": check_spf(domain),
        "dmarc": check_dmarc(domain),
        "dkim": check_dkim(domain),
    }


def render_report(results: list) -> str:
    lines = ["# Email Authentication Report (SPF / DKIM / DMARC)\n"]
    lines.append(
        "Checks the DNS-level controls that prevent attackers from sending "
        "spoofed email that appears to come from your domain — the primary "
        "technical defence against Business Email Compromise (BEC).\n"
    )

    for result in results:
        domain = result["domain"]
        lines.append(f"## {domain}\n")
        lines.append("| Control | Status | Detail |")
        lines.append("|---|---|---|")
        for control in ("spf", "dmarc", "dkim"):
            r = result[control]
            icon = {"PASS": "✅", "WARN": "⚠️", "FAIL": "❌"}[r["status"]]
            lines.append(f"| {control.upper()} | {icon} {r['status']} | {r['detail']} |")
        lines.append("")

    overall_fail = any(
        r[c]["status"] == "FAIL" for r in results for c in ("spf", "dmarc", "dkim")
    )
    lines.append("## Summary\n")
    if overall_fail:
        lines.append(
            "⚠️ **One or more domains have failing controls.** An attacker could "
            "currently send email that appears to come from your domain. "
            "Prioritise fixing FAIL items first, then tighten WARN items."
        )
    else:
        lines.append("✅ No FAIL-level findings. Review any WARN items to fully harden configuration.")

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Check SPF/DKIM/DMARC configuration for one or more domains.")
    parser.add_argument("--domains-file", required=True, help="Text file with one domain per line")
    parser.add_argument("--output", required=True, help="Path to write the markdown report")
    args = parser.parse_args()

    domains = [
        line.strip()
        for line in Path(args.domains_file).read_text().splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]

    results = [check_domain(d) for d in domains]
    report = render_report(results)
    Path(args.output).write_text(report)
    print(f"Report written to {args.output}")

    has_fail = any(r[c]["status"] == "FAIL" for r in results for c in ("spf", "dmarc", "dkim"))
    if has_fail:
        exit(1)


if __name__ == "__main__":
    main()
