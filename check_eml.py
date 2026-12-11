"""Run one .eml file through every CounterPhish check, without starting the server.

Usage:  python check_eml.py email.eml [--own-domain contoso.com] [--trusted-server mx.contoso.com] [--json]
"""
import argparse                                   # reads the command-line options
import json                                       # for the optional --json output
import os                                         # to read TRUSTED_AUTHSERV from the environment
import sys
from email import policy                          # modern, decoding email-parsing rules
from email.parser import BytesParser              # turns raw email bytes into a message object
from email.utils import parseaddr                 # splits 'Name <a@b.com>' into name and address

from app.classify import classify
from app.content import check_body, check_obfuscation
from app.headers import check_auth_results, check_sender
from app.links import analyze_link, extract_links
from app.scoring import check_text, verdict


def analyze_eml(path, own_domain="", trusted_server=""):
    """Parse the file, run all checks, and return a dictionary of results."""
    with open(path, "rb") as f:                   # emails are bytes, so open in binary mode
        msg = BytesParser(policy=policy.default).parse(f)

    sender = str(msg["From"] or "")               # headers can be missing, so default to empty text
    reply_to = str(msg["Reply-To"] or "")
    subject = str(msg["Subject"] or "")
    part = msg.get_body(preferencelist=("html", "plain"))   # prefer the HTML body, fall back to plain text
    html = part.get_content() if part else ""     # the body text ('' if the email has no body)

    if not own_domain:                            # default: treat the recipient's domain as "your" domain
        own_domain = parseaddr(str(msg["To"] or ""))[1].rpartition("@")[2].lower()

    auth = [str(h) for h in msg.get_all("Authentication-Results", [])]   # every such header in the file
    servers = sorted({h.split(";")[0].strip() for h in auth})            # which servers wrote them

    findings = check_sender(sender, reply_to, own_domain)                # who sent it
    findings += check_auth_results(auth, trusted_server)                 # SPF/DKIM/DMARC, only from the trusted server
    findings += check_obfuscation(sender, subject)                       # hidden characters
    findings += check_body(html)                                         # image-only mail, tracking pixels
    findings += check_text(subject, html)                                # pressure and offer wording
    links = extract_links(html)
    for href, text in links:
        findings += analyze_link(href, text, own_domain)                 # every link in the email

    result = verdict(findings)
    result["category"] = classify(sender, subject, html, str(msg["List-Unsubscribe"] or ""),
                                  str(msg["List-ID"] or ""), str(msg["Precedence"] or ""))
    result["links_checked"] = len(links)
    result["own_domain"] = own_domain
    result["auth_servers_seen"] = servers
    result["auth_evaluated"] = bool(trusted_server)
    return result


def main():
    ap = argparse.ArgumentParser(description="Analyze a .eml file with CounterPhish")
    ap.add_argument("eml", help="path to the .eml file")
    ap.add_argument("--own-domain", default="", help="your organisation's domain (default: the To address's domain)")
    ap.add_argument("--trusted-server", default=os.environ.get("TRUSTED_AUTHSERV", ""),
                    help="the server name your mail system puts first in Authentication-Results")
    ap.add_argument("--json", action="store_true", help="print machine-readable JSON")
    args = ap.parse_args()

    try:
        r = analyze_eml(args.eml, args.own_domain, args.trusted_server)
    except OSError as e:                          # file missing, unreadable, or a folder
        print(f"Can't read {args.eml}: {e.strerror}", file=sys.stderr)
        sys.exit(1)

    if args.json:
        print(json.dumps(r, indent=2))
        return
    print(f"File: {args.eml}")
    print(f"Phishing verdict: {r['verdict']} (score {r['score']})")
    for reason in r["reasons"]:
        print(f"  - {reason}")
    cat = r["category"]
    print(f"Category: {cat['category']}")
    for reason in cat["reasons"]:
        print(f"  - {reason}")
    print(f"Links checked: {r['links_checked']}   Own domain used: {r['own_domain'] or '(none)'}")
    if not r["auth_evaluated"]:
        print("Note: SPF/DKIM/DMARC were not evaluated. Add --trusted-server NAME to include them."
              + (f" Servers seen: {', '.join(r['auth_servers_seen'])}" if r["auth_servers_seen"] else ""))


if __name__ == "__main__":
    main()
