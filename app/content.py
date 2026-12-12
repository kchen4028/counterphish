"""Checks for evasion tricks: invisible characters, image-only emails and hidden tracking pixels."""
import re
import unicodedata                              # lets us ask Python what kind of character each one is
from html.parser import HTMLParser
from app.links import Finding

# Characters that take up no space or almost none. Spammers insert them inside words
# ("Cred<hair space>it") so keyword filters no longer match, while people still read the word.
INVISIBLE = set("\u00ad\u200a\u2009\u200b\u200c\u200d\u200e\u200f\u2060\ufeff")
INVISIBLE |= {chr(c) for c in range(0xE0000, 0xE01F0)}   # "tag" characters and extra variation selectors

# Bold, italic and script "maths" alphabets that imitate ordinary letters, to slip past keyword filters.
STYLED_RE = re.compile("[\U0001d400-\U0001d7ff]{3,}")


def normalise(text: str) -> str:
    """Undo the spacing tricks so later pattern matching sees what a human sees."""
    out = []
    text = STYLED_RE.sub(lambda m: unicodedata.normalize("NFKC", m.group(0)), text)
    for ch in text:                             # look at every character
        if ch in INVISIBLE:
            continue                            # delete invisible characters, rejoining split words
        if unicodedata.category(ch) == "Zs" and ch not in " \u00a0":
            out.append(" ")                     # exotic space characters become a normal space
        else:
            out.append(ch)                      # everything else is kept as is
    return "".join(out)


def count_odd_chars(text: str) -> int:
    """Count invisible or exotic-space characters. A no-break space (U+00A0) is common in real mail, so it's excluded."""
    return sum(1 for ch in text
               if ch in INVISIBLE or (unicodedata.category(ch) == "Zs" and ch not in " \u00a0"))


def check_obfuscation(sender: str, subject: str) -> list[Finding]:
    """Flag a sender name or subject stuffed with invisible characters. Two or more is deliberate."""
    findings = []
    if STYLED_RE.search(f"{sender} {subject}"):
        findings.append(Finding(3, "Sender or subject is written in look-alike styled letters used to evade filters"))
    if count_odd_chars(sender) >= 2:
        findings.append(Finding(3, "Sender name contains hidden spacing characters used to evade filters"))
    if count_odd_chars(subject) >= 2:
        findings.append(Finding(3, "Subject contains hidden spacing characters used to evade filters"))
    return findings


class _BodyParser(HTMLParser):
    """Collects the text a reader would see, plus every image's size and visibility."""

    def __init__(self):
        super().__init__()
        self.text = []                          # visible text pieces
        self.images = []                        # (width, height, hidden) for each <img>
        self._skip = 0                          # >0 while inside <style>, <script>, <head> or <title>

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("style", "script", "head", "title"):
            self._skip += 1                     # text in these tags is never shown to the reader
        if tag == "img":
            style = (a.get("style") or "").replace(" ", "").lower()
            hidden = "display:none" in style or "visibility:hidden" in style or a.get("hidden") is not None
            self.images.append((a.get("width"), a.get("height"), hidden))

    def handle_endtag(self, tag):
        if tag in ("style", "script", "head", "title") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip and data.strip():
            self.text.append(data.strip())


def check_body(html: str) -> list[Finding]:
    """Flag image-only emails and hidden tracking pixels."""
    p = _BodyParser()
    p.feed(html[:500_000])
    findings = []
    visible = len(normalise(" ".join(p.text)))
    if p.images and visible < 30:               # pictures but almost no real words
        findings.append(Finding(2, "Email is mostly images with almost no text, which hides it from text filters"))
    if any(h or w in ("0", "1") or ht in ("0", "1") for w, ht, h in p.images):
        findings.append(Finding(1, "Email contains a hidden tracking pixel that reports when you open it"))
    return findings


def parse_body(html: str):
    """Return (visible_text, images) for an HTML body. Reused by the spam and advertisement classifier."""
    p = _BodyParser()                           # same parser the tracking-pixel check uses
    p.feed(html[:500_000])                      # cap the size so huge emails can't hog the CPU
    return normalise(" ".join(p.text)), p.images   # text with spacing tricks undone, plus image details
