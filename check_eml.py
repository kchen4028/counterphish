"""Run one .eml file through every CounterPhish check, without starting the server.

Usage:  python check_eml.py email.eml [--own-domain contoso.com] [--trusted-server mx.contoso.com] [--json]
"""
import argparse                                   # reads the command-line options
import json                                       # for the optional --json output
import os                                         # to read TRUSTED_AUTHSERV from the environment
import sys

from app.analyze import analyze_bytes


def analyze_eml(path, own_domain="", trusted_server="", trust_top_auth=False):
    """Read the file, run all checks, and return a dictionary of results."""
    with open(path, "rb") as f:                   # emails are bytes, so open in binary mode
        return analyze_bytes(f.read(), own_domain, trusted_server, trust_top_auth)


def main():
    ap = argparse.ArgumentParser(description="Analyze a .eml file with CounterPhish")
    ap.add_argument("eml", help="path to the .eml file")
    ap.add_argument("--own-domain", default="", help="your organisation's domain (default: the To address's domain)")
    ap.add_argument("--trusted-server", default=os.environ.get("TRUSTED_AUTHSERV", ""),
                    help="the server name your mail system puts first in Authentication-Results")
    ap.add_argument("--trust-top-auth", action="store_true",
                    help="believe the top Authentication-Results header (Microsoft 365 writes no server name)")
    ap.add_argument("--json", action="store_true", help="print machine-readable JSON")
    args = ap.parse_args()

    try:
        r = analyze_eml(args.eml, args.own_domain, args.trusted_server, args.trust_top_auth)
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
        print("Note: SPF/DKIM/DMARC were not evaluated. Add --trusted-server NAME or --trust-top-auth."
              + (f" Servers seen: {', '.join(r['auth_servers_seen'])}" if r["auth_servers_seen"] else ""))


if __name__ == "__main__":
    main()
