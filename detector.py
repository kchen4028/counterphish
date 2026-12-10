import os
import re
import socket
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from urllib.parse import urlparse

from bs4 import BeautifulSoup
import requests


def extract_address_parts(header):
    _, addr = parseaddr(str(header or ""))
    addr = addr.strip().lower()
    if "@" not in addr:
        return "", ""
    local, domain = addr.rsplit("@", 1)
    return local, domain


def extract_urls(html_body, text_body):
    urls = set()
    mismatched_links = []

    if html_body:
        soup = BeautifulSoup(html_body, "html.parser")
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            visible_text = " ".join(a.get_text().split()).lower()
            if href.startswith(("http://", "https://")):
                urls.add(href)
                parsed = urlparse(href)
                # Flag if visible text looks like a domain/brand that differs from the link host
                if "." in visible_text and " " not in visible_text:
                    clean_visible = visible_text.replace("www.", "")
                    clean_host = (parsed.hostname or "").lower().replace("www.", "")
                    if clean_visible and clean_host and clean_visible != clean_host:
                        mismatched_links.append((visible_text, href))

    for match in re.findall(r"https?://[^\s<>\"']+", text_body or ""):
        urls.add(match.rstrip(".,);]"))

    return sorted(urls), mismatched_links


def is_ip_host(host):
    if not host:
        return False
    try:
        socket.inet_aton(host)
        return True
    except OSError:
        return False


def check_virustotal_url(url, api_key):
    if not api_key:
        return None
    try:
        resp = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            headers={"x-apikey": api_key},
            data={"url": url},
            timeout=10,
        )
        if resp.status_code != 200:
            return None
        analysis_id = resp.json().get("data", {}).get("id")
        if not analysis_id:
            return None
        report = requests.get(
            f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
            headers={"x-apikey": api_key},
            timeout=10,
        )
        if report.status_code != 200:
            return None
        stats = report.json().get("data", {}).get("attributes", {}).get("stats", {})
        return int(stats.get("malicious", 0))
    except requests.RequestException:
        return None


def analyze_email(path):
    vt_key = os.getenv("VT_API_KEY", "")
    with open(path, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)

    findings = []
    _, from_domain = extract_address_parts(msg.get("From"))
    _, reply_domain = extract_address_parts(msg.get("Reply-To"))

    if reply_domain and from_domain and reply_domain != from_domain:
        findings.append((2, f"Reply-To domain ({reply_domain}) differs from From ({from_domain})"))

    # Note: Authentication-Results can be forged unless validated from a trusted receiving hop
    auth_headers = " ".join(str(h) for h in msg.get_all("Authentication-Results", [])).lower()
    for proto in ("spf", "dkim", "dmarc"):
        if f"{proto}=fail" in auth_headers:
            findings.append((2, f"{proto.upper()} failed in Authentication-Results"))

    html_part = msg.get_body(preferencelist=("html",))
    text_part = msg.get_body(preferencelist=("plain",))
    html_body = html_part.get_content() if html_part else ""
    text_body = text_part.get_content() if text_part else ""

    visible_text = BeautifulSoup(html_body, "html.parser").get_text(" ") if html_body else text_body
    combined_text = f"{msg.get('Subject', '')} {visible_text}".lower()

    if re.search(r"\b(urgent|verify your account|account suspended|password expires|wire transfer)\b", combined_text):
        findings.append((1, "Urgency, credential, or payment language detected"))

    urls, mismatched_links = extract_urls(html_body, text_body)
    for visible, href in mismatched_links:
        findings.append((3, f"Link text '{visible}' does not match destination '{href}'"))

    for url in urls:
        host = (urlparse(url).hostname or "").lower()
        if is_ip_host(host):
            findings.append((3, f"Raw IP URL found: {url}"))
        if host.startswith("xn--"):
            findings.append((2, f"Punycode (IDN) domain in URL: {host}"))

        malicious_count = check_virustotal_url(url, vt_key)
        if malicious_count and malicious_count > 0:
            findings.append((5, f"Threat feed flagged {url} ({malicious_count} engines)"))

    score = sum(pts for pts, _ in findings)
    return score, findings


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python analyzer.py path/to/email.eml")
        sys.exit(1)

    score, findings = analyze_email(sys.argv[1])
    verdict = "likely phishing" if score >= 5 else "suspicious" if score >= 2 else "low signal"
    print(f"Score {score}: {verdict}")
    for pts, reason in findings:
        print(f"  +{pts} {reason}")