"""Sorts email into: likely_spam, advertisement, sales_outreach, transactional or not_promotional.

This is separate from the phishing verdict. An email can be both (a scam advert) or neither.
Whether an advert counts as 'spam' depends on whether the person asked for it, which we can't
know from one email, so the rules lean on signs of deception instead of on the topic alone.
"""
import re
from app.content import count_odd_chars, normalise, parse_body   # hidden-character count, text cleanup, body parser
from app.scoring import OFFER_RE                                  # reuse the 'credit limit / prize' offer pattern

# --- Signals that an email is mass-mailed advertising ----------------------------------------
UNSUB_RE = re.compile(r"unsubscribe|opt[- ]out|manage (your )?(email )?preferences|email preferences", re.I)
PROMO_RE = re.compile(r"sale\b|discount|\d+\s?% off|limited[- ]time|free shipping|buy now|shop now|order now|"
                      r"coupon|promo code|special offer|exclusive (deal|offer)|save up to|black friday|"
                      r"cyber monday|clearance|today only|while supplies last", re.I)
CTA_RE = re.compile(r"shop now|buy now|order now|get started|sign up|claim (your|now)|apply now|view (the )?offer", re.I)

# --- Signals of a cold sales message from a person or company trying to sell to you ----------
SALES_PATTERNS = [re.compile(p, re.I) for p in (
    r"(book|schedule) a (quick |short )?(call|demo|meeting)",
    r"(15|20|30)[- ]minute (call|chat|demo)",
    r"quick (call|chat)",
    r"i (came across|noticed|saw) your (company|website|business|profile)",
    r"we help (companies|businesses|teams|brands)",
    r"our (services|solution|platform)",
    r"lead generation|increase your (sales|revenue|traffic)|grow your business|\bseo\b|web design|digital marketing",
    r"free (audit|consultation|trial|quote|demo)",
)]

# --- Signals of junk or scam mail -----------------------------------------------------------
SPAM_TOPICS_RE = re.compile(r"viagra|cialis|casino|lottery|jackpot|bitcoin|forex|weight loss|miracle|"
                            r"work from home|make money|earn \$|inheritance|click here to claim|congratulations,? you|"
                            r"free spins|no[- ]deposit|jackpot|sex ?dating|hot singles|erectile|male enhancement|"
                            r"freispiele|singles? (in|aus) (your|der)|personal loans?|no prescription", re.I)

# --- Receipts, shipping notices and similar mail people expect (so we don't call them adverts) ---
TRANSACTIONAL_RE = re.compile(r"your (order|receipt|invoice|payment|subscription|booking|reservation|package)|"
                              r"order (confirmation|#)|receipt|password reset|verification code|security code|"
                              r"one-time (code|passcode)|has shipped|appointment (reminder|confirmation)", re.I)


def classify(sender, subject, html, list_unsubscribe="", list_id="", precedence=""):
    """Return {'category', 'reasons', 'scores'}. Thresholds are starting guesses; tune them on labelled mail."""
    text, images = parse_body(html)                       # what a reader would see in the body
    subj = normalise(subject)                             # subject with hidden characters removed
    full = f"{subj} {text[:20_000]}"                      # subject plus body, capped, for pattern matching
    ad = sales = spam = 0                                 # one running score per category
    ad_r, sales_r, spam_r = [], [], []                    # plain-language reasons per category

    # Advertisement evidence
    bulk = bool(list_unsubscribe or list_id or precedence.lower() in {"bulk", "list", "junk"})
    unsub_text = bool(UNSUB_RE.search(full))              # does the body mention unsubscribing?
    if bulk:
        ad += 3; ad_r.append("Sent as bulk mail (mailing-list headers present)")
    if unsub_text:
        ad += 2; ad_r.append("Contains unsubscribe or email-preference wording")
    promo = {m.group(0).lower() for m in PROMO_RE.finditer(full)}   # distinct promotional phrases found
    if len(promo) >= 2:
        ad += 2; ad_r.append("Uses several promotional phrases (sale, discount, free shipping...)")
    elif promo:
        ad += 1; ad_r.append("Uses a promotional phrase")
    if CTA_RE.search(full):
        ad += 1; ad_r.append("Has a call to action such as 'shop now' or 'sign up'")

    # Cold sales outreach evidence
    hits = [p for p in SALES_PATTERNS if p.search(full)]  # which sales patterns matched
    if hits:
        sales += min(len(hits), 3) * 2                    # cap so one very long pitch can't run away
        sales_r.append(f"Sales-pitch wording ({len(hits)} typical phrases: calls, demos, 'we help businesses'...)")

    # Spam evidence
    if count_odd_chars(sender) >= 2 or count_odd_chars(subject) >= 2:
        spam += 3; spam_r.append("Hidden spacing characters used to evade filters")
    if OFFER_RE.search(full):
        spam += 2; spam_r.append("Unsolicited credit or money offer")
    if SPAM_TOPICS_RE.search(full):
        spam += 3; spam_r.append("Wording typical of scams or junk (lottery, crypto, miracle products...)")
    letters = [c for c in subj if c.isalpha()]
    if len(letters) >= 8 and sum(c.isupper() for c in letters) / len(letters) > 0.7:
        spam += 1; spam_r.append("Subject is mostly capital letters")
    if subj.count("!") >= 3:
        spam += 1; spam_r.append("Subject has many exclamation marks")
    if images and len(text) < 30:
        spam += 1; spam_r.append("Mostly images with almost no text")
    if promo and not bulk and not unsub_text:
        spam += 2; spam_r.append("Promotional mail with no way to unsubscribe")

    # Decide. Order matters: junk first, then expected notices, then sales, then adverts.
    if spam >= 4:
        category, reasons = "likely_spam", spam_r + (ad_r if ad >= 3 else [])
    elif TRANSACTIONAL_RE.search(subj):
        category, reasons = "transactional", ["Looks like a receipt, shipping notice or account message"]
    elif sales >= 3 and sales >= ad:
        category, reasons = "sales_outreach", sales_r
    elif ad >= 3:
        category, reasons = "advertisement", ad_r
    else:
        category, reasons = "not_promotional", []
    return {"category": category, "reasons": reasons, "scores": {"ad": ad, "sales": sales, "spam": spam}}
