"""Measure the detector against folders of known phishing and known legitimate email.

Usage:
  python evaluate.py --phishing DIR --legit DIR [--split dev|test|all] [--json out.json]

The split is by a hash of the message subject, so "dev" (used for tuning) and "test" (never looked at
while tuning) stay the same from run to run. A message counts as "flagged" when the verdict is
suspicious or likely_phishing.
"""
import argparse
import collections
import hashlib
import json
import os
import re
from concurrent.futures import ProcessPoolExecutor
from email import policy
from email.parser import BytesHeaderParser
from pathlib import Path

from check_eml import analyze_eml

SKIP_SUFFIXES = {".json", ".js", ".md"}          # metadata files that sit next to some corpora


def split_of(path: Path) -> str:
    """Put every message with the same subject in the same half, so copies of one campaign
    (or replies in one thread) can't be tuned on in "dev" and then counted again in "test"."""
    key = ""
    try:
        with open(path, "rb") as f:
            subject = str(BytesHeaderParser(policy=policy.default).parse(f)["Subject"] or "")
        key = re.sub(r"[\W\d_]+", "", re.sub(r"(?i)^\s*((re|fwd?):\s*)+", "", subject)).lower()
    except Exception:
        pass                                     # unreadable header: fall back to the file name
    return "dev" if hashlib.sha256((key or path.name).encode()).digest()[0] % 2 == 0 else "test"


def list_files(folder: str, split: str) -> list[Path]:
    files = [p for p in sorted(Path(folder).rglob("*")) if p.is_file() and p.suffix not in SKIP_SUFFIXES]
    return [p for p in files if split == "all" or split_of(p) == split]


def run_one(args):
    path, trust_top = args
    try:
        r = analyze_eml(str(path), trust_top_auth=trust_top)
        spam = r["category"]["category"] == "likely_spam"
        return str(path), r["verdict"], r["score"], r["reasons"], None, spam
    except Exception as e:                       # a crash is a result too: report it, don't hide it
        return str(path), None, None, [], type(e).__name__, False


def measure(folder: str, split: str, trust_top: bool = False) -> dict:
    with ProcessPoolExecutor(max_workers=os.cpu_count()) as pool:
        rows = list(pool.map(run_one, [(p, trust_top) for p in list_files(folder, split)], chunksize=20))
    verdicts = collections.Counter(v or "error" for _, v, *_ in rows)
    reasons = collections.Counter(r for row in rows for r in row[3])
    errors = collections.Counter(row[4] for row in rows if row[4])
    return {"total": len(rows), "verdicts": dict(verdicts), "errors": dict(errors),
            "flagged": verdicts["suspicious"] + verdicts["likely_phishing"],
            "warned": sum(row[1] in ("suspicious", "likely_phishing") or row[5] for row in rows),
            "top_reasons": reasons.most_common(15), "rows": rows}


def summarise(phish: dict | None, legit: dict | None) -> dict:
    out = {}
    if phish and phish["total"]:
        out["phishing_total"] = phish["total"]
        out["phishing_flagged"] = phish["flagged"]
        out["detection_rate"] = phish["flagged"] / phish["total"]
        out["phishing_verdicts"] = phish["verdicts"]
        out["phishing_warned"] = phish["warned"]          # flagged as phishing OR categorised as spam
        out["warned_rate"] = phish["warned"] / phish["total"]
    if legit and legit["total"]:
        out["legit_total"] = legit["total"]
        out["legit_flagged"] = legit["flagged"]
        out["false_positive_rate"] = legit["flagged"] / legit["total"]
        out["legit_verdicts"] = legit["verdicts"]
        out["legit_warned"] = legit["warned"]
        out["legit_warned_rate"] = legit["warned"] / legit["total"]
    return out


def main():
    ap = argparse.ArgumentParser(description="Measure CounterPhish accuracy")
    ap.add_argument("--phishing", required=True, help="folder of known phishing .eml files")
    ap.add_argument("--legit", help="folder of known legitimate messages")
    ap.add_argument("--split", choices=["dev", "test", "all"], default="test")
    ap.add_argument("--trust-top-auth", action="store_true",
                    help="believe the top Authentication-Results header (only if your mail system wrote it)")
    ap.add_argument("--json", help="write the summary to this file")
    args = ap.parse_args()

    phish = measure(args.phishing, args.split, args.trust_top_auth)
    legit = measure(args.legit, args.split, args.trust_top_auth) if args.legit else None
    summary = {"split": args.split, "trust_top_auth": args.trust_top_auth, **summarise(phish, legit)}
    for name, m in (("PHISHING", phish), ("LEGITIMATE", legit)):
        if m:
            print(f"\n{name}: {m['flagged']}/{m['total']} flagged ({m['flagged'] / max(m['total'], 1):.1%})")
            print(f"  verdicts: {m['verdicts']}")
            print(f"  flagged or marked spam: {m['warned']} ({m['warned'] / max(m['total'], 1):.1%})")
            if m["errors"]:
                print(f"  could not be read: {m['errors']}")
            for reason, n in m["top_reasons"]:
                print(f"  {n:6d}  {reason}")
    if args.json:
        Path(args.json).write_text(json.dumps(summary, indent=2) + "\n")


if __name__ == "__main__":
    main()
