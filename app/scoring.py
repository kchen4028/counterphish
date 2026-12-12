"""Turns a list of Findings into one verdict the Outlook panel can show."""
import re
from app.links import Finding
from app.content import normalise

# Pressure language is weak evidence on its own, so it earns few points.
PRESSURE_RE = re.compile(
    r"urgent|immediately|within 24 hours|account (will be |has been |is )?(suspended|locked|closed|blocked|limited)|"
    r"verify your (account|identity)|password (will )?expire|unusual sign.?in|action (is )?required|last (chance|notice|warning)|"
    r"expires? (today|tonight|soon)|payment (was )?(declined|failed)|we (have )?blocked|"
    r"urgente|sua conta|expira (hoje|em)|dringend|letzte (chance|mahnung|warnung)|ihr konto|verf\u00e4llt|"
    r"dernier (rappel|avis)|votre compte|laatste (kans|herinnering)|uw (account|rekening)|su cuenta", re.I)

# Requests that go after passwords, wallets or card details.
CREDENTIAL_RE = re.compile(
    r"recovery phrase|seed phrase|(confirm|update|validate|verify) your (password|wallet|card details|payment (details|method|information))|"
    r"(re-?activate|unlock|restore) your account|keep your (current |same )?password|mailbox (is )?(almost )?full|"
    r"atualiz[ae] (seus|sua)|konto (best\u00e4tigen|verifizieren)", re.I)

# Unsolicited money, credit or prize offers, a staple of scam and spam campaigns.
OFFER_RE = re.compile(
    r"credit limit|pre-?approved|\$\s?\d[\d,]*\s+(credit|offer|reward|gift|bonus)|"
    r"you('ve| have)( been)? (won|selected|chosen)|claim (your |a |the |my )?(free )?(prize|reward|gift|bonus|spins|winnings)|"
    r"free spins|no[- ]deposit|gift ?card (worth|winner)|\d[\d.,]*\s?(btc|bnb|usdt)\b|"
    r"gewinnspiel|sie haben (gewonnen|einen gewinn)|gutschein .{0,40}im wert von|freispiele|"
    r"gagnez|f\u00e9licitations|gefeliciteerd|parab\u00e9ns|resgat(e|ar) (seus|seu|agora)|pontos .{0,30}(expir|venc)", re.I)


def check_text(subject: str, body_text: str) -> list[Finding]:
    """Flag urgency and offer wording. Text is normalised first so hidden-character tricks don't hide words."""
    text = normalise(f"{subject} {body_text[:20_000]}")        # cap the text we scan, then undo spacing tricks
    findings = []
    if PRESSURE_RE.search(text):
        findings.append(Finding(1, "Message pressures you to act quickly or verify an account"))
    if CREDENTIAL_RE.search(text):
        findings.append(Finding(2, "Message asks you to confirm a password, wallet or payment details"))
    if OFFER_RE.search(text):
        findings.append(Finding(2, "Message pushes an unsolicited money, credit or prize offer"))
    return findings


def verdict(findings: list[Finding]) -> dict:
    """Combine findings. Thresholds are starting guesses: tune them on a labelled test set."""
    # Sum points, but count each distinct reason once so repeated links don't inflate the score.
    unique = {f.reason: f for f in findings}.values()
    score = sum(f.points for f in unique)
    label = "likely_phishing" if score >= 6 else "suspicious" if score >= 3 else "no_strong_signs"
    reasons = [f.reason for f in sorted(unique, key=lambda f: -f.points)]   # strongest reasons first
    return {"verdict": label, "score": score, "reasons": reasons}
