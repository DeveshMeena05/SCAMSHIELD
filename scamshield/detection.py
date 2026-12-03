import re
from urllib.parse import urlparse
URL = re.compile(r'https?://[^\s<>"\']+', re.I)
URGENT = ("urgent", "immediately", "suspended", "verify now", "final warning", "act now")
SENSITIVE = ("password", "one-time password", "otp", "verify your account", "bank details", "login")
ADS = ("unsubscribe", "limited-time offer", "sale", "discount", "promo code", "special offer")
def analyze(sender, subject, body):
    text = f"{subject}\n{body}".lower()
    score, reasons = 0, []
    for raw in URL.findall(body or ""):
        host = (urlparse(raw.rstrip(".,);]")).hostname or "").lower()
        if host and (host.replace(".", "").isdigit() or host.startswith("xn--") or host.count("-") >= 3):
            score += 25; reasons.append(f"Unusual URL host pattern: {host}")
    if any(x in text for x in URGENT):
        score += 20; reasons.append("Urgency or pressure language")
    if any(x in text for x in SENSITIVE):
        score += 20; reasons.append("Credential or sensitive-information request")
    if urls_lure(text) and URL.search(body or ""):
        score += 15; reasons.append("Link combined with a common lure")
    ad_hits = [x for x in ADS if x in text]
    if ad_hits: reasons.append("Promotional language: " + ", ".join(ad_hits[:3]))
    score = min(score, 100)
    if score >= 55: category = "phishing/scam"
    elif score >= 30: category = "suspicious"
    elif ad_hits: category = "advertising/spam"; score = max(score, 10)
    else: category = "no obvious risk" if text.strip() else "unknown"
    if not reasons: reasons.append("No strong indicators found; this does not prove the message is safe")
    return {"classification": category, "risk_score": score, "reasons": reasons}
def urls_lure(text):
    return any(x in text for x in ("claim prize", "gift card", "payment failed", "click here"))
