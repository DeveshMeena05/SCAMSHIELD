import json
from scamshield.models import Finding
from scamshield.detection import analyze
SAMPLES = [
("demo-001","security@example.invalid","Urgent: verify your account now","Your account is suspended. Verify your account immediately at http://192.0.2.10/login"),
("demo-002","offers@shop.example.invalid","Limited-time offer","Sale today! Use promo code SPRING. Unsubscribe anytime."),
("demo-003","colleague@example.invalid","Meeting notes","Here are the notes from our meeting."),
("demo-004","billing@example.invalid","Payment failed - click here","Final warning: payment failed. Click here at https://xn--bad-example.invalid/"),
("demo-005","newsletter@example.invalid","Weekly newsletter","Articles and product updates. Unsubscribe if needed.")]
def seed_demo(db):
    n=0
    for sid,sender,subject,body in SAMPLES:
        if db.query(Finding).filter_by(source_item_id=sid).first(): continue
        r=analyze(sender,subject,body)
        db.add(Finding(source="demo",source_item_id=sid,sender=sender,subject=subject,preview=body,
          classification=r["classification"],risk_score=r["risk_score"],reasons_json=json.dumps(r["reasons"]),synthetic=True)); n+=1
    db.commit(); return n
