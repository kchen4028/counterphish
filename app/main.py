"""CounterPhish API. Run with: uvicorn app.main:app --reload"""
import os                                           # reads environment variables (secrets live there, not in code)
import secrets                                      # constant-time comparison for API keys
from pathlib import Path
from fastapi.responses import FileResponse
from fastapi.concurrency import run_in_threadpool
from fastapi.staticfiles import StaticFiles
from fastapi import Depends, FastAPI, Header, HTTPException, Request   # the web framework pieces we use
from pydantic import BaseModel, Field               # request models with automatic validation

from app.analyze import analyze, analyze_bytes
from app.headers import check_inbox_rules
from app.scoring import verdict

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
    recipient: str = Field(default="", max_length=500)        # the mailbox owner's address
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
    return analyze(req.sender, req.reply_to, req.subject, req.html, req.recipient, req.own_domain,
                   req.auth_results, os.environ.get("TRUSTED_AUTHSERV", ""),
                   os.environ.get("TRUST_TOP_AUTH_RESULTS", "") == "1",   # set to 1 for Microsoft 365
                   req.list_unsubscribe, req.list_id, req.precedence)


@app.post("/account/rules", dependencies=[Depends(require_key)])
def account_rules(req: RulesRequest):
    return verdict(check_inbox_rules(req.rules, req.own_domain))


# --- Web page for testing .eml files, and the Outlook add-in's task pane -------------------------
ROOT = Path(__file__).resolve().parent.parent
MAX_EML_BYTES = 15_000_000


@app.post("/check/eml", dependencies=[Depends(require_key)])
async def check_eml_upload(request: Request, own_domain: str = "", trust_top_auth: bool = False):
    """The request body is the raw .eml file. It is checked in memory and never saved."""
    raw = bytearray()
    async for chunk in request.stream():             # stop reading as soon as a file is too big
        raw += chunk
        if len(raw) > MAX_EML_BYTES:
            raise HTTPException(status_code=413, detail="File is larger than 15 MB")
    return await run_in_threadpool(analyze_bytes, bytes(raw), own_domain[:253],
                                   os.environ.get("TRUSTED_AUTHSERV", ""), trust_top_auth)


@app.get("/benchmark")
def benchmark():
    return FileResponse(ROOT / "web" / "benchmark.json")


@app.get("/")
def home():
    # Only scripts and styles from this server may run: email text shown on the page stays inert.
    return FileResponse(ROOT / "web" / "index.html", headers={
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"})


app.mount("/web", StaticFiles(directory=ROOT / "web"), name="web")
app.mount("/addin", StaticFiles(directory=ROOT / "outlook-addin"), name="addin")
