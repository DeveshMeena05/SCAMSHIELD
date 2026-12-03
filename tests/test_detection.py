from scamshield.detection import analyze
def test_phishing():
    r=analyze("security@example.invalid","Urgent verify now","Your account is suspended. Enter password at http://192.0.2.1/login")
    assert r["classification"]=="phishing/scam" and r["risk_score"]>=55
def test_ad():
    r=analyze("offers@example.invalid","Limited-time offer","Sale today. Promo code. Unsubscribe anytime.")
    assert r["classification"]=="advertising/spam"
def test_no_false_claim_of_safety():
    r=analyze("a@example.invalid","Meeting","Here are notes.")
    assert "does not prove" in r["reasons"][0]
