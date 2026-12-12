"""Sender and header checks, plus a compromised-account check on inbox rules."""
import re
from email.utils import parseaddr           # splits 'Name <a@b.com>' into ('Name', 'a@b.com')
from app.content import normalise
from app.links import RISKY_ENDINGS, Finding, on_host, registered_domain


# Brands that phishing most often names in the sender, with the domains each really sends from.
# A label such as "paypal" also covers country versions (paypal.de); a full domain must match exactly.
BRANDS = {
    "microsoft|office ?365|outlook team": {"microsoft.com", "microsoftonline.com", "office.com", "office365.com",
                                           "microsoftemail.com", "sharepointonline.com"},
    "paypal": {"paypal"},
    "^apple$|apple (id|support|pay|store|care|security)|icloud": {"apple.com", "icloud.com"}, "amazon": {"amazon"},
    "netflix": {"netflix"}, "facebook|instagram": {"facebook.com", "facebookmail.com", "instagram.com", "meta.com"},
    "docusign": {"docusign.com", "docusign.net"}, "dropbox": {"dropbox.com", "dropboxmail.com"},
    "dhl": {"dhl"}, "fedex": {"fedex"}, "^ups|ups (express|delivery|support|team|parcel)": {"ups"}, "correios": {"correios.com.br"},
    "bradesco": {"bradesco.com.br"}, "banco do brasil": {"bb.com.br", "bancodobrasil.com.br"},
    "mercado ?pago": {"mercadopago", "mercadolivre.com"}, "santander": {"santander"},
    "^ledger|ledger (support|live|team)": {"ledger.com"}, "trezor": {"trezor.io"}, "trust ?wallet": {"trustwallet.com"},
    "metamask": {"metamask.io"}, "coinbase": {"coinbase.com"}, "binance": {"binance"},
    "mcafee": {"mcafee.com"}, "norton (security|antivirus|lifelock|360)": {"norton.com"},
}
BRAND_RES = [(re.compile(rf"\b({names})\b"), domains) for names, domains in BRANDS.items()]

# Sender domains that anyone can create in minutes and that are widely abused.
THROWAWAY_SENDERS = ("onmicrosoft.com", "firebaseapp.com")


def split_sender(from_header: str) -> tuple[str, str]:
    """Return (display_name, address). Falls back to the <...> part when the standard parser gives up,
    which happens with unquoted commas or '@' signs in the name (common in junk mail)."""
    header = from_header or ""
    name, addr = parseaddr(header)
    if "@" not in addr:
        found = re.findall(r"<\s*([^<>\s]+@[^<>\s]+)\s*>", header)
        if found:
            name, addr = header[:header.rfind("<")].strip(' "\''), found[-1]
    return name, addr


def _domain(address: str) -> str:
    """Return the lower-case domain part of an email address ('' if there isn't one)."""
    return split_sender(address)[1].rpartition("@")[2].lower().strip(" >.")


def check_sender(from_header: str, reply_to: str = "", own_domain: str = "",
                 recipient: str = "", subject: str = "", bulk: bool = False) -> list[Finding]:
    """Look for display-name tricks, throwaway sender domains and a Reply-To that goes elsewhere."""
    findings = []
    name, addr = split_sender(from_header)              # display name and real address
    from_dom = _domain(addr)
    plain_name = normalise(name).lower()                # hidden and styled letters undone

    if from_header and "@" not in from_header:
        findings.append(Finding(3, "Sender has no real email address"))

    # 'paypal.com <attacker@evil.test>': the display name pretends to be a different address.
    m = re.search(r"[\w.-]+\.[a-z]{2,}", plain_name)
    if m and from_dom and registered_domain(m.group(0)) != registered_domain(from_dom):
        findings.append(Finding(3, "Sender's display name shows a different domain than the real address"))
    elif from_dom:
        reg = registered_domain(from_dom)
        for pattern, allowed in BRAND_RES:
            if pattern.search(plain_name) and reg not in allowed and reg.split(".")[0] not in allowed:
                findings.append(Finding(4, "Sender's name uses a well-known brand but the address is not that company's"))
                break

    if on_host(from_dom, THROWAWAY_SENDERS):
        findings.append(Finding(3, "Sent from a free cloud-service address that is often abused"))
    if from_dom.rsplit(".", 1)[-1] in RISKY_ENDINGS:
        findings.append(Finding(2, "Sender's domain ending is common in junk mail"))

    # Replies silently going to another domain is a classic business-email-compromise move.
    # Mailing lists do this legitimately, so it counts for less on list mail.
    rt_dom = _domain(reply_to)
    if rt_dom and from_dom and registered_domain(rt_dom) != registered_domain(from_dom):
        findings.append(Finding(1 if bulk else 2, "Reply-To sends your answer to a different domain than the sender"))

    # Someone claiming to be internal but sending from outside needs extra care.
    if "." in own_domain and name and own_domain.split(".")[0] in plain_name \
            and registered_domain(from_dom) != registered_domain(own_domain):
        findings.append(Finding(2, "Sender's name mentions your organisation but the address is external"))

    me = split_sender(recipient)[1].lower()
    if me:
        if addr.lower() == me:
            findings.append(Finding(2, "Sender address is your own address, which is easy to fake"))
        if me in normalise(subject).lower() or me in plain_name:
            findings.append(Finding(2, "Your email address is pasted into the subject or sender name"))
    return findings


def check_auth_results(auth_headers: list[str], trusted_server: str = "", trust_top: bool = False) -> list[Finding]:
    """Read SPF/DKIM/DMARC results, but ONLY from the header written by YOUR mail system.

    Attackers can add their own fake 'Authentication-Results' headers. We accept a header when its
    first token (the authserv-id) is the server you named. Microsoft 365 writes no authserv-id, so for
    it set trust_top: only the FIRST header is read, the one added last by the receiving system.
    Returns at most one finding, so a single forwarding problem isn't counted three times.
    """
    if trust_top:
        trusted = auth_headers[:1]
    else:
        trusted = [h for h in auth_headers
                   if trusted_server and h.strip().split(";")[0].strip().lower() == trusted_server.lower()]
    low = " ".join(trusted).lower()
    if re.search(r"\b(dmarc|compauth)=fail", low):
        return [Finding(3, "Sender could not be authenticated (DMARC check failed)")]
    failed = [c.upper() for c in ("spf", "dkim") if re.search(rf"\b{c}=(fail|softfail|permerror)", low)]
    if failed:
        return [Finding(2 if len(failed) == 2 else 1, f"{' and '.join(failed)} check failed")]
    return []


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
