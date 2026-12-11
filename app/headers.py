"""Sender and header checks, plus a compromised-account check on inbox rules."""
import re
from email.utils import parseaddr           # splits 'Name <a@b.com>' into ('Name', 'a@b.com')
from app.links import Finding, registered_domain


def _domain(address: str) -> str:
    """Return the lower-case domain part of an email address ('' if there isn't one)."""
    return parseaddr(address or "")[1].rpartition("@")[2].lower()


def check_sender(from_header: str, reply_to: str = "", own_domain: str = "") -> list[Finding]:
    """Look for display-name tricks and a Reply-To that sends answers somewhere else."""
    findings = []
    name, addr = parseaddr(from_header or "")           # display name and real address
    from_dom = _domain(addr)

    # 'paypal.com <attacker@evil.test>': the display name pretends to be a different address.
    m = re.search(r"[\w.-]+\.[a-z]{2,}", name.lower())
    if m and registered_domain(m.group(0)) != registered_domain(from_dom):
        findings.append(Finding(3, "Sender's display name shows a different domain than the real address"))

    # Replies silently going to another domain is a classic business-email-compromise move.
    rt_dom = _domain(reply_to)
    if rt_dom and registered_domain(rt_dom) != registered_domain(from_dom):
        findings.append(Finding(2, "Reply-To sends your answer to a different domain than the sender"))

    # Someone claiming to be internal but sending from outside needs extra care.
    if own_domain and name and own_domain.split(".")[0] in name.lower() \
            and registered_domain(from_dom) != registered_domain(own_domain):
        findings.append(Finding(2, "Sender's name mentions your organisation but the address is external"))
    return findings


def check_auth_results(auth_headers: list[str], trusted_server: str) -> list[Finding]:
    """Read SPF/DKIM/DMARC results, but ONLY from the header written by YOUR mail system.

    Attackers can add their own fake 'Authentication-Results' headers, so we ignore any header
    whose first token (the authserv-id) is not the server we trust.
    """
    findings = []
    for header in auth_headers:
        if header.strip().split(";")[0].strip().lower() != trusted_server.lower():
            continue                                    # not written by our server: ignore it
        low = header.lower()
        for check in ("spf", "dkim", "dmarc"):
            if re.search(rf"\b{check}=(fail|softfail|permerror)", low):
                findings.append(Finding(2, f"{check.upper()} check failed"))
    return findings


# --- Compromised-account detection -------------------------------------------------------------
# Attackers who take over a mailbox often add an inbox rule that forwards mail out or hides replies.
# Input is the JSON Microsoft Graph returns from GET /users/{id}/mailFolders/inbox/messageRules.
HIDING_FOLDERS = {"deleteditems", "junkemail", "rss feeds", "rss subscriptions", "conversation history"}
BAIT_WORDS = {"invoice", "payment", "password", "wire", "bank", "security", "mfa"}


def check_inbox_rules(rules: list[dict], own_domain: str) -> list[Finding]:
    """Score a user's inbox rules. An empty result means nothing suspicious was found."""
    findings = []
    for rule in rules:
        if not rule.get("isEnabled", True):
            continue                                    # disabled rules do nothing
        actions = rule.get("actions", {})
        name = rule.get("displayName", "(unnamed)")

        # Forwarding or redirecting mail to an outside address leaks everything the user receives.
        for key in ("forwardTo", "redirectTo", "forwardAsAttachmentTo"):
            for r in actions.get(key, []) or []:
                addr = r.get("emailAddress", {}).get("address", "")
                if registered_domain(_domain(addr)) != registered_domain(own_domain):
                    findings.append(Finding(6, f"Rule '{name}' forwards mail to outside address {addr}"))

        if actions.get("delete") or actions.get("permanentDelete"):
            findings.append(Finding(4, f"Rule '{name}' deletes incoming mail"))

        folder = str(actions.get("moveToFolder", "")).lower()
        if folder in HIDING_FOLDERS:
            findings.append(Finding(3, f"Rule '{name}' moves mail to a folder users rarely check"))

        # A rule that quietly marks mail as read AND matches money/security words hides alerts.
        words = " ".join(rule.get("conditions", {}).get("subjectContains", []) +
                         rule.get("conditions", {}).get("bodyContains", [])).lower()
        if actions.get("markAsRead") and any(w in words for w in BAIT_WORDS):
            findings.append(Finding(3, f"Rule '{name}' hides mail about money or security"))
    return findings
