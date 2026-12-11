"""Turns a list of Findings into one verdict the Outlook panel can show."""
import re
from app.links import Finding
from app.content import normalise

# Pressure language is weak evidence on its own, so it earns few points.
PRESSURE_RE = re.compile(r"urgent|immediately|within 24 hours|account (will be )?(suspended|locked|closed)|"
                         r"verify your (account|identity)|password (will )?expire|unusual sign.?in", re.I)


# Unsolicited money or credit offers, a staple of scam and spam campaigns.
OFFER_RE = re.compile(r"credit limit|pre-?approved|\$\s?\d[\d,]*\s+(credit|offer|reward|gift|bonus)|"
                      r"you('ve| have) (won|been selected)|claim your (prize|reward|gift)", re.I)


def check_text(subject: str, body_text: str) -> list[Finding]:
    """Flag urgency and offer wording. Text is normalised first so hidden-character tricks don't hide words."""
    text = normalise(f"{subject} {body_text[:20_000]}")        # cap the text we scan, then undo spacing tricks
    findings = []
    if PRESSURE_RE.search(text):
        findings.append(Finding(1, "Message pressures you to act quickly or verify an account"))
    if OFFER_RE.search(text):
        findings.append(Finding(2, "Message pushes an unsolicited credit or money offer"))
    return findings


def verdict(findings: list[Finding]) -> dict:
    """Combine findings. Thresholds are starting guesses: tune them on a labelled test set."""
    # Sum points, but count each distinct reason once so repeated links don't inflate the score.
    unique = {f.reason: f for f in findings}.values()
    score = sum(f.points for f in unique)
    label = "likely_phishing" if score >= 6 else "suspicious" if score >= 3 else "no_strong_signs"
    reasons = [f.reason for f in sorted(unique, key=lambda f: -f.points)]   # strongest reasons first
    return {"verdict": label, "score": score, "reasons": reasons}
