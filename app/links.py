"""Link analysis: pull links out of an email and judge each one WITHOUT visiting it.

Never fetching the URL is deliberate. Fetching attacker-controlled links from
your server risks server-side request forgery (SSRF) and tips the attacker off.
"""
import re                                   # regular expressions, used to find bare URLs in text
import ipaddress                            # lets us recognise raw IP addresses like 192.168.0.1
from dataclasses import dataclass           # a compact way to define small data-holding classes
from html.parser import HTMLParser          # standard-library HTML parser (safe: it never runs scripts)
from urllib.parse import parse_qs, urlsplit # splits a URL into scheme, host, path and so on

# Each Finding is one reason a link looks bad: how many points it adds, and a plain-language reason.
@dataclass
class Finding:
    points: int                             # severity weight; bigger means more suspicious
    reason: str                             # sentence shown to the user in the Outlook panel

# Domains whose names attackers commonly imitate. Extend this list; also add the customer's own domain per request.
PROTECTED_DOMAINS = {"microsoft.com", "office.com", "microsoftonline.com", "paypal.com",
                     "google.com", "apple.com", "amazon.com", "docusign.com", "dropbox.com"}

# Link shorteners hide the real destination, so we treat them as mildly suspicious.
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rebrand.ly"}

# Services where anyone can publish a page for free, which phishing kits lean on heavily.
FREE_HOSTING = ("firebaseapp.com", "web.app", "run.app", "cloudfunctions.net", "workers.dev", "pages.dev",
                "r2.dev", "appspot.com", "glitch.me", "repl.co", "ipfs.io", "dweb.link", "translate.goog",
                "storage.googleapis.com", "blob.core.windows.net", "web.core.windows.net", "linodeobjects.com",
                "weebly.com", "wixsite.com", "000webhostapp.com", "blogspot.com", "sites.google.com", "forms.gle")
S3_RE = re.compile(r"(^|\.)s3([.-][a-z0-9-]+)?\.amazonaws\.com$")

# Cheap domain endings that show up far more often in junk mail than in business mail.
RISKY_ENDINGS = {"icu", "top", "xyz", "click", "cyou", "sbs", "cfd", "rest", "quest", "buzz", "monster", "bond",
                 "lol", "gq", "cf", "tk", "ml", "ga"}

# Free picture hosts. Companies serve their own images; throwaway campaigns often use these.
PUBLIC_IMAGE_HOSTS = ("imgur.com", "postimg.cc", "ibb.co", "gyazo.com", "zupimages.net", "imgchest.com")
IMG_SRC_RE = re.compile(r"<img\b[^>]*?\bsrc\s*=\s*[\"']?(https?://[^\s\"'>]+)", re.I)


def on_host(host: str, domains) -> bool:
    """True if `host` is one of `domains` or a subdomain of one."""
    return any(host == d or host.endswith("." + d) for d in domains)


def check_image_hosts(html: str) -> list:
    """Flag bodies whose pictures come from free public image hosts."""
    for src in IMG_SRC_RE.findall(html[:500_000]):
        try:
            host = (urlsplit(src).hostname or "").lower()
        except ValueError:
            continue
        if on_host(host, PUBLIC_IMAGE_HOSTS):
            return [Finding(2, "Pictures are loaded from a free public image host")]
    return []


# Registered domains often have two-label suffixes (example.co.uk). A real product should use the
# Public Suffix List (the `tldextract` package); this small set keeps the demo dependency-free.
TWO_PART_SUFFIXES = {"co.uk", "org.uk", "com.au", "co.nz", "co.jp", "com.br", "co.za", "co.in"}


class _LinkParser(HTMLParser):
    """Walks the HTML and records every <a href> together with the text the reader sees."""

    def __init__(self):
        super().__init__()                  # initialise the parent HTMLParser machinery
        self.links = []                     # list of (href, visible_text) pairs we have found
        self._href = None                   # href of the <a> tag we are currently inside, if any
        self._text = []                     # pieces of visible text collected inside that tag

    def handle_starttag(self, tag, attrs):
        if tag == "a":                      # we only care about anchor tags
            self._href = dict(attrs).get("href")   # attrs is a list of pairs; turn into dict, read href
            self._text = []                 # start collecting fresh visible text

    def handle_data(self, data):
        if self._href is not None:          # only keep text that is inside an <a> tag
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:   # the anchor just closed
            self.links.append((self._href.strip(), "".join(self._text).strip()))  # save the pair
            self._href = None               # we are no longer inside an anchor


URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.I)   # matches http(s) URLs written as plain text


def extract_links(html: str, limit: int = 50):
    """Return up to `limit` (href, visible_text) pairs. The limit stops huge emails from hogging the CPU."""
    parser = _LinkParser()                  # create the parser
    parser.feed(html[:500_000])             # cap how much HTML we read, for the same reason
    found = list(parser.links)              # links from <a> tags
    seen = {h for h, _ in found} | {t for _, t in found}  # URLs already covered, including URL-shaped link text
    for m in URL_RE.findall(html[:500_000]):  # now find URLs that appear as plain text
        if m not in seen:                   # skip duplicates
            found.append((m, ""))           # plain-text URLs have no separate visible text
            seen.add(m)
    return found[:limit]                    # enforce the limit


def registered_domain(host: str) -> str:
    """Reduce 'login.mail.example.co.uk' to 'example.co.uk' (the part an attacker had to buy)."""
    labels = host.split(".")                # break the hostname into dot-separated labels
    if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_PART_SUFFIXES:
        return ".".join(labels[-3:])        # keep three labels for two-part suffixes
    return ".".join(labels[-2:])            # otherwise keep the last two


def _normalise(label: str) -> str:
    """Collapse common character tricks so 'rnicrosoft' and 'micr0soft' look like 'microsoft'."""
    label = label.replace("rn", "m").replace("vv", "w")   # two letters that look like one
    return label.translate(str.maketrans("0135", "oles"))  # digits that look like letters: 0->o 1->l 3->e 5->s


def _distance(a: str, b: str) -> int:
    """Levenshtein edit distance: the minimum single-character edits turning a into b."""
    prev = list(range(len(b) + 1))          # distances from the empty string to each prefix of b
    for i, ca in enumerate(a, 1):           # walk through each character of a
        cur = [i]                           # cost of turning a[:i] into the empty string
        for j, cb in enumerate(b, 1):       # compare with each character of b
            cur.append(min(prev[j] + 1,     # delete a character
                           cur[j - 1] + 1,  # insert a character
                           prev[j - 1] + (ca != cb)))  # substitute (free if the characters match)
        prev = cur                          # move to the next row
    return prev[-1]                         # distance for the full strings


def _looks_like(reg: str, targets) -> str | None:
    """Return the protected domain that `reg` imitates, or None. Exact matches are NOT imitations."""
    for target in targets:
        if reg == target:                   # the real domain is fine
            return None
    for target in targets:
        t_label, _, t_tld = target.partition(".")   # 'paypal', 'com'
        r_label, _, r_tld = reg.partition(".")
        if _normalise(r_label) == t_label and r_label != t_label:
            return target                   # character-swap trick, e.g. paypa1.com
        if _distance(r_label, t_label) == 1 and len(t_label) >= 5:
            return target                   # one-letter typo, e.g. micros0ft / paypall
        if r_label == t_label and r_tld != t_tld:
            return target                   # same name, different ending, e.g. paypal.co
    return None


def unwrap(href: str) -> str:
    """Return the real destination of a link rewritten by Microsoft Defender Safe Links.

    Without this, every link in a protected mailbox appears to go to Microsoft, which hides
    the true site and makes honest link text look like a mismatch.
    """
    try:
        parts = urlsplit(href)
        if (parts.hostname or "").endswith(".safelinks.protection.outlook.com"):
            return parse_qs(parts.query).get("url", [href])[0]
    except ValueError:
        pass
    return href


def analyze_link(href: str, text: str = "", own_domain: str = "") -> list[Finding]:
    """Judge one link and return the list of reasons it looks suspicious (empty list = nothing found)."""
    findings: list[Finding] = []            # we collect reasons here
    href = unwrap(href)
    try:
        parts = urlsplit(href)              # break the URL into pieces
        host = (parts.hostname or "").lower().rstrip(".")  # hostname, lower-cased, no trailing dot
    except ValueError:                      # malformed URL such as an invalid IPv6 literal
        return [Finding(2, "Link is malformed")]

    scheme = parts.scheme.lower()
    if scheme in ("javascript", "data", "vbscript"):   # these run code or embed content
        return [Finding(4, f"Link uses the risky '{scheme}:' scheme")]
    if scheme not in ("http", "https") or not host:
        return findings                     # mailto:, tel:, anchors and so on are ignored

    if "@" in parts.netloc:                 # 'http://paypal.com@evil.test' really goes to evil.test
        findings.append(Finding(3, "Link hides its real destination using an @ sign"))

    try:
        ipaddress.ip_address(host)          # raises ValueError if host is not an IP
        findings.append(Finding(3, "Link points to a raw IP address instead of a website name"))
        return findings                     # none of the domain checks below make sense for an IP
    except ValueError:
        pass                                # not an IP, so carry on

    if "xn--" in host:                      # punycode: how non-English lookalike characters are encoded
        findings.append(Finding(3, "Link uses look-alike international characters (punycode)"))

    reg = registered_domain(host)           # the domain the attacker had to register
    if reg in SHORTENERS:
        findings.append(Finding(1, "Link uses a URL shortener, which hides the destination"))

    if on_host(host, FREE_HOSTING) or S3_RE.search(host):
        findings.append(Finding(3, "Link goes to a free hosting service where anyone can publish a page"))
    if host.rsplit(".", 1)[-1] in RISKY_ENDINGS:
        findings.append(Finding(2, "Link uses a domain ending that is common in junk mail"))

    targets = PROTECTED_DOMAINS | ({own_domain.lower()} if "." in own_domain else set())
    imitated = _looks_like(reg, targets)    # does it imitate a brand or the customer's own domain?
    if imitated:
        findings.append(Finding(4, f"Link domain '{reg}' imitates '{imitated}'"))
    else:
        for target in targets:              # brand placed in a subdomain: paypal.com.evil.test
            if reg != target and (host.startswith(target + ".") or f".{target}." in host):
                findings.append(Finding(3, f"Link puts '{target}' in front of a different domain '{reg}'"))
                break

    if host.count(".") >= 4:                # very deep subdomains are a common obfuscation
        findings.append(Finding(1, "Link has an unusually long chain of subdomains"))

    shown = text.strip().lower()            # what the reader sees on the link
    if shown.startswith(("http://", "https://", "www.")) or re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}(/.*)?", shown):
        shown_host = urlsplit(shown if "//" in shown else "//" + shown).hostname or ""
        if registered_domain(shown_host) != reg:   # the text says one site, the link goes to another
            findings.append(Finding(4, f"Link text shows '{shown_host}' but it goes to '{host}'"))

    return findings
