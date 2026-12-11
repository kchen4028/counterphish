"""CounterPhish API. Run with: uvicorn app.main:app --reload"""
import os                                           # reads environment variables (secrets live there, not in code)
import secrets                                      # constant-time comparison for API keys
from fastapi import Depends, FastAPI, Header, HTTPException   # the web framework pieces we use
from pydantic import BaseModel, Field               # request models with automatic validation

from app.content import check_body, check_obfuscation
from app.classify import classify
from app.headers import check_auth_results, check_inbox_rules, check_sender
from app.links import analyze_link, extract_links
from app.scoring import check_text, verdict

app = FastAPI(title="CounterPhish")                 # the web application object


def require_key(x_api_key: str = Header(default="")):
    """Reject requests that don't carry the shared secret. Replace with Entra ID token validation for production."""
    expected = os.environ.get("COUNTERPHISH_API_KEY", "")
    # Refuse to run unprotected: an empty configured key would otherwise match an empty header.
    if not expected or not secrets.compare_digest(x_api_key, expected):
        raise HTTPException(status_code=401, detail="Unauthorized")


class CheckRequest(BaseModel):
    """What the Outlook add-in sends. max_length stops oversized payloads."""
    sender: str = Field(max_length=500)             # the From header
    reply_to: str = Field(default="", max_length=500)
    subject: str = Field(default="", max_length=1000)
    html: str = Field(default="", max_length=1_000_000)       # email body as HTML
    auth_results: list[str] = Field(default_factory=list, max_length=10)  # Authentication-Results headers
    own_domain: str = Field(default="", max_length=253)       # the customer's own domain, e.g. contoso.com
    list_unsubscribe: str = Field(default="", max_length=2000)  # List-Unsubscribe header, if present
    list_id: str = Field(default="", max_length=500)            # List-ID header, if present
    precedence: str = Field(default="", max_length=50)          # Precedence header (bulk/list/junk), if present


class RulesRequest(BaseModel):
    """Inbox rules as returned by Microsoft Graph, for compromised-account checks."""
    own_domain: str = Field(max_length=253)
    rules: list[dict] = Field(max_length=200)


@app.post("/check", dependencies=[Depends(require_key)])
def check(req: CheckRequest):
    findings = check_sender(req.sender, req.reply_to, req.own_domain)           # who sent it
    findings += check_auth_results(req.auth_results, os.environ.get("TRUSTED_AUTHSERV", ""))  # SPF/DKIM/DMARC
    findings += check_obfuscation(req.sender, req.subject)                      # hidden characters
    findings += check_body(req.html)                                            # image-only mail, tracking pixels
    findings += check_text(req.subject, req.html)                               # pressure and offer wording
    links = extract_links(req.html)
    for href, text in links:                                                    # every link in the email
        findings += analyze_link(href, text, req.own_domain)
    result = verdict(findings)
    result["category"] = classify(req.sender, req.subject, req.html, req.list_unsubscribe,
                                  req.list_id, req.precedence)   # spam / advertisement / sales / etc.
    result["links_checked"] = len(links)             # tell the user how much was actually examined
    return result                                    # NOTE: email content is never logged or stored


@app.post("/account/rules", dependencies=[Depends(require_key)])
def account_rules(req: RulesRequest):
    return verdict(check_inbox_rules(req.rules, req.own_domain))
