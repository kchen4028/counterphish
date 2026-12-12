import os
from fastapi.testclient import TestClient
from app.links import analyze_link, extract_links
from app.headers import check_auth_results, check_inbox_rules, check_sender
from app.scoring import verdict

def reasons(fs): return " | ".join(f.reason for f in fs)

def test_legit_link_is_clean():
    assert analyze_link("https://www.microsoft.com/en-us", "microsoft.com") == []

def test_lookalikes():
    assert "imitates" in reasons(analyze_link("https://paypa1.com/login"))
    assert "imitates" in reasons(analyze_link("https://rnicrosoft.com"))
    assert "imitates" in reasons(analyze_link("https://paypal.co"))

def test_own_domain_lookalike():
    assert "imitates" in reasons(analyze_link("https://contos0.com", own_domain="contoso.com"))

def test_brand_in_subdomain_and_at_sign():
    assert "in front of" in reasons(analyze_link("https://paypal.com.evil.test/x"))
    assert "@" in reasons(analyze_link("https://paypal.com@evil.test"))

def test_text_mismatch_and_ip_and_scheme():
    assert "goes to" in reasons(analyze_link("https://evil.test/a", "https://www.microsoft.com"))
    assert "raw IP" in reasons(analyze_link("http://203.0.113.5/login"))
    assert "javascript" in reasons(analyze_link("javascript:alert(1)"))

def test_extract_links():
    html = '<a href="https://a.test/x">https://b.test</a> and plain https://c.test/y'
    assert len(extract_links(html)) == 2

def test_fake_auth_header_ignored():
    forged = ["evil.test; spf=fail"]
    assert check_auth_results(forged, "mx.contoso.com") == []
    assert check_auth_results(["mx.contoso.com; dkim=fail"], "mx.contoso.com")

def test_sender_tricks():
    fs = check_sender('"paypal.com" <x@evil.test>', "r@other.test")
    assert len(fs) == 2

def test_inbox_rule_forwarding():
    rules = [{"displayName": "x", "isEnabled": True,
              "actions": {"forwardTo": [{"emailAddress": {"address": "a@evil.test"}}]}}]
    assert verdict(check_inbox_rules(rules, "contoso.com"))["verdict"] == "likely_phishing"

def test_api_requires_key_and_works():
    os.environ["COUNTERPHISH_API_KEY"] = "secret"
    from app.main import app
    c = TestClient(app)
    body = {"sender": "IT <x@evil.test>", "subject": "Urgent: verify your account",
            "html": '<a href="https://evil.test/a">https://www.microsoft.com</a>'}
    assert c.post("/check", json=body).status_code == 401
    r = c.post("/check", json=body, headers={"X-API-Key": "secret"})
    assert r.status_code == 200 and r.json()["verdict"] == "suspicious"


# --- Regression test modelled on a real scam email (synthetic: no real addresses or domains) ---
from app.content import check_body, check_obfuscation
from app.scoring import check_text

SCAM_SUBJECT = "\u200a\u200aJo\u200ahn,\u200a\u2005It\u2019s\u2005here!\u200a\u2005View\u2005your\u2005$1000\u2005Cred\u200ait\u2005Li\u200amit\u2005Offer"
SCAM_SENDER = '"\u200a\u200aC\u200aard\u2005Applicatio\u200an" <x@scam.test>'
SCAM_HTML = ('<html><head><style>.a{color:red}</style></head><body>'
             '<a href="https://join.scam.test/a"><img src="https://join.scam.test/1.png"></a>'
             '<img src="https://join.scam.test/p.gif" width="0" height="0" style="display: none!important">'
             '</body></html>')

def scam_findings():
    f = check_obfuscation(SCAM_SENDER, SCAM_SUBJECT) + check_body(SCAM_HTML) + check_text(SCAM_SUBJECT, SCAM_HTML)
    for h, t in extract_links(SCAM_HTML):
        f += analyze_link(h, t)
    return f

def test_scam_sample_is_caught():
    r = verdict(scam_findings())
    assert r["verdict"] == "likely_phishing", r
    joined = " ".join(r["reasons"])
    for word in ("hidden spacing", "images", "tracking pixel", "money, credit or prize"):
        assert word in joined

def test_hidden_chars_dont_hide_words():
    assert "money, credit or prize" in reasons(check_text(SCAM_SUBJECT, ""))

def test_normal_newsletter_not_overflagged():
    html = "<html><body><p>" + "Here is our monthly update with real readable content. " * 3 + \
           '</p><img src="https://x.test/p.gif" width="1" height="1"></body></html>'
    r = verdict(check_body(html) + check_obfuscation("News <n@x.test>", "Monthly update"))
    assert r["verdict"] == "no_strong_signs" and r["score"] == 1

def test_plain_email_clean():
    assert check_body("<p>Hi, can we meet at 3pm tomorrow to review the contract draft?</p>") == []
    assert check_obfuscation("Bob <b@x.test>", "Meeting tomorrow") == []


# --- Spam / advertisement / sales classification ---
from app.classify import classify

def test_newsletter_is_advertisement():
    html = "<p>Spring sale! 30% off everything, free shipping today only. Shop now. Unsubscribe | Manage preferences</p>"
    r = classify("Shop <s@x.test>", "Spring sale", html, list_unsubscribe="<mailto:u@x.test>")
    assert r["category"] == "advertisement", r

def test_cold_sales_email():
    html = ("<p>Hi Sam, I came across your company and we help businesses increase your sales with SEO. "
            "Do you have a 15-minute call this week? Happy to book a quick demo.</p>")
    assert classify("Pat <p@x.test>", "Quick question", html)["category"] == "sales_outreach"

def test_scam_sample_is_spam():
    html = SCAM_HTML
    r = classify(SCAM_SENDER, SCAM_SUBJECT, html, list_unsubscribe="<https://join.scam.test/u>")
    assert r["category"] == "likely_spam", r

def test_ordinary_and_receipt():
    assert classify("Bob <b@x.test>", "Meeting tomorrow", "<p>Can we meet at 3pm to review the contract draft?</p>")["category"] == "not_promotional"
    assert classify("Shop <s@x.test>", "Your order #1234 has shipped", "<p>Total $42.00. Thanks!</p>")["category"] == "transactional"


# --- .eml file import ---
def test_check_eml_file(tmp_path):
    from check_eml import analyze_eml
    eml = ("From: IT <x@evil.test>\nTo: Sam <sam@contoso.com>\nSubject: Urgent: verify your account\n"
           "Content-Type: text/html; charset=UTF-8\n\n"
           '<a href="https://contos0.com/login">https://www.contoso.com</a>\n')
    p = tmp_path / "t.eml"
    p.write_text(eml)
    r = analyze_eml(str(p))
    assert r["own_domain"] == "contoso.com"          # taken from the To header
    assert r["verdict"] == "likely_phishing"          # lookalike of the recipient's domain plus text mismatch
    assert r["category"]["category"] in {"not_promotional", "likely_spam", "advertisement", "sales_outreach", "transactional"}


# --- Rules added after testing against real phishing samples ---
from app.analyze import analyze, analyze_bytes

def test_brand_name_from_wrong_domain():
    assert "well-known brand" in reasons(check_sender("Microsoft account team <a@random.test>"))
    assert "well-known brand" in reasons(check_sender("PayPal <x@outlook.com>"))

def test_brand_rule_leaves_real_senders_and_people_alone():
    for sender in ("Microsoft <no-reply@accountprotection.microsoft.com>", "PayPal <service@paypal.de>",
                   "John Norton <jn@x.test>", "Project Follow-ups <pm@x.test>", "Apple Valley Dental <o@x.test>"):
        assert check_sender(sender) == [], sender

def test_sender_without_an_address():
    assert "no real email address" in reasons(check_sender('"Facebook" <>'))

def test_free_hosting_and_risky_ending():
    assert "free hosting" in reasons(analyze_link("https://abc.firebaseapp.com/login"))
    assert "free hosting" in reasons(analyze_link("https://bucket.s3.eu-west-1.amazonaws.com/a.html"))
    assert "domain ending" in reasons(analyze_link("https://prizes.icu/x"))

def test_microsoft_365_auth_header_has_no_server_name():
    top = "spf=fail (sender IP is 203.0.113.9) smtp.mailfrom=x.test; dmarc=fail action=none; compauth=fail"
    assert check_auth_results([top]) == []                      # ignored unless you opt in
    assert "DMARC" in reasons(check_auth_results([top], trust_top=True))
    assert check_auth_results(["spf=pass; dmarc=pass", top], trust_top=True) == []   # only the first counts

def test_styled_letters_are_read_as_normal_text():
    bonus = "".join(chr(0x1D608 + ord(c) - ord("A")) for c in "BONUS")
    assert "styled letters" in reasons(check_obfuscation("a@x.test", bonus))

def test_modern_legitimate_mail_is_not_flagged():
    reset = analyze("Microsoft account team <no-reply@microsoft.com>", subject="Password reset code",
                    html="<p>Use this code to verify your account: 123456.</p>",
                    recipient="sam@contoso.com", own_domain="contoso.com",
                    auth_results=["spf=pass; dkim=pass; dmarc=pass; compauth=pass"], trust_top_auth=True)
    news = analyze("Shop <news@shop.test>", subject="Spring sale",
                   html='<p>Thirty percent off this week only, see the new range in store. Unsubscribe</p>'
                        '<img src="https://shop.test/p.gif" width="1" height="1">', list_unsubscribe="<u>")
    assert reset["verdict"] == news["verdict"] == "no_strong_signs", (reset, news)

def test_damaged_files_do_not_crash():
    for raw in (b"", b"not an email at all", b"From: <>\nContent-Type: text/html; charset=nonsense-9\n\n<p>hi</p>"):
        assert analyze_bytes(raw)["verdict"] in {"no_strong_signs", "suspicious", "likely_phishing"}


# --- Safe Links, web page and upload ---
from app.links import unwrap

def test_safe_links_are_unwrapped():
    wrapped = "https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fwww.contoso.com%2Fa&data=x"
    assert unwrap(wrapped) == "https://www.contoso.com/a"
    assert analyze_link(wrapped, "www.contoso.com") == []

def test_web_page_and_eml_upload():
    os.environ["COUNTERPHISH_API_KEY"] = "secret"
    from app.main import app
    c = TestClient(app)
    assert "test bench" in c.get("/").text
    assert c.get("/benchmark").json()["runs"]
    assert c.get("/addin/taskpane.html").status_code == 200
    eml = b'From: "Facebook" <>\nSubject: hi\n\nhello'
    assert c.post("/check/eml", content=eml).status_code == 401
    r = c.post("/check/eml", content=eml, headers={"X-API-Key": "secret"})
    assert r.status_code == 200 and r.json()["verdict"] == "suspicious"
    assert c.post("/check/eml", content=b"x" * 15_000_001, headers={"X-API-Key": "secret"}).status_code == 413
