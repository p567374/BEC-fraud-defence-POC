# Procedure: Verifying Bank/Payment Detail Changes

This is the single most effective control against invoice fraud, and it
costs nothing to implement — it's a process, not a tool. Email
authentication (SPF/DKIM/DMARC) stops *spoofed* domains; it does **not**
stop an attacker who has compromised a real supplier's actual mailbox and
is emailing from their genuine address. This procedure covers that gap.

## The rule

**Any email requesting a change to bank details, payment details, or
where money should be sent — regardless of who it appears to be from —
must be verified by phone before acting on it.**

This applies even if:
- The email comes from a known, trusted contact's correct email address.
- The email includes convincing letterhead, signatures, or references to
  a real ongoing order.
- The request seems urgent or time-sensitive (urgency is itself a red
  flag — see the phishing checklist).

## The verification step

1. **Do not reply to the email** and do not call any phone number
   provided in that email — both could be controlled by the attacker.
2. **Look up the supplier's phone number independently** — from a
   previous invoice, their official website, or a saved contact — not
   from the email in question.
3. **Call and confirm verbally** that the bank detail change is genuine
   before making any payment or updating your records.
4. **Log the verification** — date, who you spoke to, and how you
   confirmed it — for your own audit trail.
5. If the supplier cannot be reached or the story doesn't add up, pause
   the payment and escalate to the business owner before proceeding.

## Applies to

- Supplier payment/bank detail changes (City Plumbing, Screwfix,
  Wolseley, etc.)
- Any request claiming to be from the business owner asking for an
  urgent payment or purchase
- Customer refund requests received by email

## Why this matters more than the technical controls

Attackers increasingly compromise real mailboxes rather than spoofing
domains, which bypasses SPF/DKIM/DMARC entirely. A verified phone call is
the one control that works regardless of how convincing the email looks.
