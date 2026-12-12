"""The one place that runs every email check. The API, the command line and the web page all use it."""
from email import policy
from email.parser import BytesParser

from app.classify import classify
from app.content import check_body, check_obfuscation
from app.headers import check_auth_results, check_sender, split_sender
from app.links import analyze_link, check_image_hosts, extract_links
from app.scoring import check_text, verdict


def analyze(sender, reply_to="", subject="", html="", recipient="", own_domain="", auth_results=(),
            trusted_server="", trust_top_auth=False, list_unsubscribe="", list_id="", precedence=""):
    """Run all checks on one message and return the verdict, category and reasons."""
    bulk = bool(list_unsubscribe or list_id or precedence.lower() in {"bulk", "list", "junk"})
    findings = check_sender(sender, reply_to, own_domain, recipient, subject, bulk)       # who sent it
    findings += check_auth_results(list(auth_results), trusted_server, trust_top_auth)    # SPF/DKIM/DMARC
    findings += check_obfuscation(sender, subject)                      # hidden or styled characters
    findings += check_body(html)                                        # image-only mail, tracking pixels
    findings += check_image_hosts(html)                                 # pictures on free hosts
    findings += check_text(subject, html)                               # pressure and offer wording
    links = extract_links(html)
    for href, text in links:                                            # every link in the email
        findings += analyze_link(href, text, own_domain)
    result = verdict(findings)
    result["category"] = classify(sender, subject, html, list_unsubscribe, list_id, precedence)
    result["links_checked"] = len(links)             # tell the user how much was actually examined
    return result                                    # NOTE: email content is never logged or stored


def _header(msg, name: str) -> str:
    """One header as text. Damaged headers are returned raw instead of crashing the whole check."""
    try:
        return str(msg[name] or "")
    except Exception:
        return next((str(v) for k, v in msg.raw_items() if k.lower() == name.lower()), "")


def _body(msg) -> str:
    """The HTML body, or the plain-text one. Unknown character sets are read as best we can."""
    try:
        part = msg.get_body(preferencelist=("html", "plain"))
    except Exception:
        return ""
    if part is None:
        return ""
    try:
        return part.get_content()
    except Exception:
        return (part.get_payload(decode=True) or b"").decode("utf-8", "replace")


def analyze_bytes(raw: bytes, own_domain="", trusted_server="", trust_top_auth=False) -> dict:
    """Parse a .eml file's bytes and check it."""
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    sender = _header(msg, "From")
    # The standard parser turns some junk senders into "<>"; keep the original text when that happens.
    if "@" not in sender:
        sender = next((str(v) for k, v in msg.raw_items() if k.lower() == "from"), sender)
    recipient = split_sender(_header(msg, "To"))[1]
    own_domain = own_domain or recipient.rpartition("@")[2].lower()      # default: the recipient's domain
    auth = [str(v) for k, v in msg.raw_items() if k.lower() == "authentication-results"]
    result = analyze(sender, _header(msg, "Reply-To"), _header(msg, "Subject"), _body(msg), recipient,
                     own_domain, auth, trusted_server, trust_top_auth, _header(msg, "List-Unsubscribe"),
                     _header(msg, "List-ID"), _header(msg, "Precedence"))
    result["subject"] = _header(msg, "Subject")[:300]
    result["sender"] = sender[:300]
    result["own_domain"] = own_domain
    result["auth_servers_seen"] = sorted({h.split(";")[0].strip()[:80] for h in auth})
    result["auth_evaluated"] = bool(trusted_server or trust_top_auth)
    return result
