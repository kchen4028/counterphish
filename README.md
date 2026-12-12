# CounterPhish

Link inspection, sender checks and compromised-account (inbox rule) checks behind a small API,
with a web test bench for .eml files and an early Outlook add-in.

## Run it
```
pip install -r requirements.txt
export COUNTERPHISH_API_KEY="long-random-string"
export TRUSTED_AUTHSERV="your-mail-server-name"   # authserv-id your mail system writes into Authentication-Results
export TRUST_TOP_AUTH_RESULTS=1                    # Microsoft 365 only: it writes no authserv-id
uvicorn app.main:app --reload
python -m pytest
```
Then open http://localhost:8000 for the test bench.

## Endpoints (send header `X-API-Key`)
- `POST /check` - one email as JSON -> verdict, score, reasons, category (likely_spam, advertisement, sales_outreach, transactional, not_promotional)
- `POST /check/eml` - the raw .eml file as the request body -> the same
- `POST /account/rules` - Graph inbox rules for one mailbox -> verdict, score, reasons

## Accuracy (12 December 2026)
"Caught" means verdict `suspicious` or `likely_phishing`. Held-out half; no rule was tuned on it.

| Version | Phishing caught (of 6514) | Legitimate wrongly flagged (of 2008) |
|---|---|---|
| Before | 32.8% | 2.4% |
| Now | 73.8% | 2.0% |
| Now, with `--trust-top-auth` | 79.0% | 2.0% |

Read these with care:
- Phishing: [rf-peixoto/phishing_pot](https://github.com/rf-peixoto/phishing_pot), honeypot mail that includes a lot of
  casino, prize and pharmacy spam. It is licensed CC BY-NC 4.0 (non-commercial): check this before relying on it for a
  commercial product. The samples are not included here.
- Legitimate: the SpamAssassin public ham corpus (2002-2003). It says little about modern marketing or account mail.
- The legitimate mail has no authentication headers, so the false alarms from that check are not measured.
- The split groups messages by subject, so one campaign using many subjects can still appear in both halves.
- Some rules (your address pasted in the subject, missing sender address) may behave differently on real mail than on
  anonymised samples.
- The spam/advertisement category has not been measured.

Reproduce:
```
git clone --depth 1 https://github.com/rf-peixoto/phishing_pot
mkdir sa ham && cd sa && npm pack @stdlib/datasets-spam-assassin && tar xzf *.tgz && cd ..
cp sa/package/data/easy-ham-*/*.txt sa/package/data/hard-ham-1/*.txt ham/
python evaluate.py --phishing phishing_pot/email --legit ham --split test [--trust-top-auth]
```

## Outlook add-in (early version)
`outlook-addin/` adds a "Check email" button that shows the verdict in a side pane. The backend serves it.
It needs HTTPS on port 3000:
```
npx office-addin-dev-certs install
uvicorn app.main:app --port 3000 --ssl-keyfile ~/.office-addin-dev-certs/localhost.key --ssl-certfile ~/.office-addin-dev-certs/localhost.crt
```
Sideload: open https://aka.ms/olksideload, then My add-ins > Add a custom add-in > Add from File, and pick
`outlook-addin/manifest.xml`. Open an email, click "Check email", and enter the API key under Settings.

Not yet tried in real Outlook (only against a stand-in for Office.js), and the manifest has not been run through
Microsoft's validator. The shared API key kept in the browser is for development only.

## Check a .eml file without the server
```
python check_eml.py email.eml
python check_eml.py email.eml --own-domain contoso.com --trusted-server mx.contoso.com
python check_eml.py email.eml --trust-top-auth --json
```

## Not built yet
- Microsoft Graph connection (new-mail notifications, reading rules, tagging mail)
- Reputation lookups (VirusTotal has licensing limits for commercial use)
- Entra ID token authentication instead of a shared key
- Sign-in log analysis, attachment scanning, QR codes, domain age (needs an outside lookup)
- A labelled set of modern legitimate mail from your own mailboxes, to measure false alarms properly

## Layout
The project on claude.ai lists the original files by bare name. On disk they live here:
`links.py content.py scoring.py headers.py main.py classify.py` (and `analyze.py`) in `app/`, `test_counterphish.py`
in `tests/`, `check_eml.py` and `evaluate.py` (listed as `tools/evaluate.py`) at the top. Add an empty `app/__init__.py` and a `pytest.ini` with
`pythonpath = .`. The add-in icons are only in the zip. `detector.py` is the first prototype and is no longer used.
