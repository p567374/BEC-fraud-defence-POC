# Business Email Compromise (BEC) Defense POC

A proof-of-concept combining a **technical control** (automated SPF/DKIM/DMARC
checking) with **procedural controls** (payment verification, phishing
awareness) to defend a small trade business against Business Email
Compromise — invoice fraud, spoofed supplier emails, and payment
redirection scams.

Grounded in **Cyber Essentials** (the UK NCSC-backed baseline scheme for
small businesses) rather than an enterprise framework, because it's built
for exactly this scale of organisation.

## Background

Modelled on the real operational risk profile of a Gas Safe registered
business: handling supplier orders (City Plumbing, Screwfix, Wolseley),
customer quotations and invoices, and leads from third-party trade sites —
all high-value email traffic that's a natural target for BEC attackers.

## What's in this POC

```
.github/workflows/email-auth-check.yml   # weekly automated DNS check
scripts/check_email_auth.py              # SPF/DKIM/DMARC checker
config/domains.example.txt               # copy to domains.txt and edit
docs/bec-risk-and-controls.md            # risk explanation + Cyber Essentials mapping
docs/bank-detail-change-verification-procedure.md  # the single highest-impact control
docs/phishing-red-flags-checklist.md     # staff quick reference
```

## Setup

1. Copy `config/domains.example.txt` to `config/domains.txt` and list the
   real domain(s) your business sends email from.
2. Push to GitHub — the workflow runs automatically every Monday, and on
   any change to the domains file or script.
3. Check the **Actions** tab job summary for the report, or download it
   as an artifact.

## Run it locally

```bash
pip install dnspython
python scripts/check_email_auth.py --domains-file config/domains.txt --output report.md
```

## Why both a script and a procedure

The DNS checks (SPF/DKIM/DMARC) stop an attacker from **spoofing** your
domain. They do nothing against an attacker who has compromised a real
supplier's actual mailbox and emails you from their genuine address —
that's a much more common real-world BEC pattern, and it's only stoppable
by process: verifying any bank/payment detail change by phone before
acting. This POC treats both as first-class controls rather than
over-indexing on the technical piece alone.

## Extending this POC

- Add a script to check for lookalike domains being registered
  (typosquatting) against your business name.
- Build a simple intake form for "supplier detail change requests" that
  enforces the verification step before a record can be marked complete.
- Expand toward full Cyber Essentials certification: firewall
  configuration review, patch management tracking, and access control
  documentation (see `docs/bec-risk-and-controls.md` for what's not yet
  covered).
