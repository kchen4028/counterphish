# CounterPhish backend

Link inspection, sender checks and compromised-account (inbox rule) checks behind a small API.

## Run it
```
pip install -r requirements.txt
export COUNTERPHISH_API_KEY="long-random-string"
export TRUSTED_AUTHSERV="your-mail-server-name"   # authserv-id your mail system writes into Authentication-Results
uvicorn app.main:app --reload
python -m pytest
```

## Endpoints (send header `X-API-Key`)
- `POST /check` - sender, headers, text and links of one email -> phishing verdict, score, reasons, plus a category (likely_spam, advertisement, sales_outreach, transactional, not_promotional)
- `POST /account/rules` - Graph inbox rules for one mailbox -> verdict, score, reasons

## Not built yet
- Microsoft Graph connection (new-mail notifications, reading rules, tagging mail)
- Reputation lookups (VirusTotal has licensing limits for commercial use)
- Entra ID token authentication instead of a shared key
- Sign-in log analysis, attachment scanning, QR codes, domain age (needs an outside lookup)
- A labelled test set to tune the weights and measure false positives

## Check a .eml file without the server
```
python check_eml.py email.eml
python check_eml.py email.eml --own-domain contoso.com --trusted-server mx.contoso.com
python check_eml.py email.eml --json
```
