# Business Email Compromise (BEC): Risk & Control Mapping

## Why this matters for a trade business

A Gas Safe registered business handles a steady flow of quotations,
invoices, and supplier orders by email — sending payment requests,
receiving "updated bank details" from suppliers, and following up on leads
from third-party sites (Check-a-Trade, MyBuilder, Gas Safe Register itself).
This pattern is exactly what BEC attackers target:

- **Invoice fraud** — an attacker intercepts or spoofs a supplier's email
  (e.g. City Plumbing, Wolseley) and sends a "change of bank details"
  message before a real invoice is due.
- **CEO/owner fraud** — an attacker impersonates the business owner asking
  an admin assistant to make an urgent payment or purchase gift cards.
- **Customer-facing spoofing** — an attacker sends a fake invoice to a
  customer that appears to come from the business's own domain, damaging
  trust and reputation even though the business itself wasn't breached.

Small trade businesses are disproportionately targeted because they
combine real money movement with typically minimal email security
configuration — exactly the gap this POC addresses.

## Why Cyber Essentials (not ISO 27001 / NIST CSF)

[Cyber Essentials](https://www.ncsc.gov.uk/cyberessentials/overview) is
the UK government-backed (NCSC) baseline scheme, purpose-built for small
businesses:

- Free self-assessment guidance, low-cost certification route.
- Increasingly a contractual requirement for public sector and larger
  commercial work — worth having even for a small trade business.
- Its five controls map directly onto practical, achievable steps rather
  than the enterprise-scale processes ISO 27001 or NIST CSF assume.

## Control Mapping

| This POC's control | Cyber Essentials control | NCSC guidance |
|---|---|---|
| SPF/DKIM/DMARC checking | Secure configuration | [Email security and anti-spoofing](https://www.ncsc.gov.uk/guidance/mail-security-mailcheck) |
| Bank-detail-change verification procedure | User education & awareness (organisational control, not one of the 5 technical controls, but expected practice) | [Small Business Guide: Phishing](https://www.ncsc.gov.uk/collection/small-business-guide/avoiding-phishing-attacks) |
| Phishing red-flags checklist | User education & awareness | NCSC Small Business Guide |
| Scheduled re-checks (weekly) | Secure configuration (ongoing maintenance, not one-off) | Cyber Essentials requires controls remain in place, not just at point of assessment |

## What this POC does not cover

This is a starting point, not a complete Cyber Essentials pathway. Full
certification also requires: firewall/router configuration review,
malware protection on all devices, a patch management process (OS and
applications updated within 14 days of a fix being released), and
documented user access control (unique logins, admin rights limited to
those who need them). Worth planning as a follow-on POC.
