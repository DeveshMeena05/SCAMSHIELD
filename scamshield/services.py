from scamshield.models import Finding, Proposal, Audit
def log(db, finding_id, event, detail=""):
    db.add(Audit(finding_id=finding_id,event=event,detail=detail)); db.commit()
def propose(db, finding):
    if finding.status != "active": raise ValueError("Only active findings can be proposed.")
    if not finding.synthetic or finding.source != "demo": raise ValueError("This source action is not implemented in this MVP.")
    old=db.query(Proposal).filter_by(finding_id=finding.id,state="pending").first()
    if old: return old
    p=Proposal(finding_id=finding.id,action="local_soft_trash",state="pending")
    db.add(p); db.commit(); db.refresh(p); log(db,finding.id,"proposal_created","Local demo soft-trash"); return p
def reject(db,p):
    if p.state != "pending": raise ValueError("Proposal is no longer pending.")
    p.state="rejected"; p.result="Rejected; original item unchanged."; db.commit()
    log(db,p.finding_id,"proposal_rejected",p.result)
def execute(db,p):
    if p.state != "pending": raise ValueError("Duplicate or non-pending action blocked.")
    f=db.get(Finding,p.finding_id)
    if not f or f.status != "active" or not f.synthetic or f.source != "demo":
        raise ValueError("Revalidation failed; no action performed.")
    f.status="trashed"; p.state="executed"; p.result="Synthetic demo item soft-trashed locally; no external source changed."
    db.commit(); log(db,f.id,"action_executed",p.result)
def restore(db,f):
    if f.status != "trashed": raise ValueError("Only trashed findings can be restored.")
    if not f.synthetic: raise ValueError("Restore unsupported for this source.")
    f.status="active"; db.commit(); log(db,f.id,"restored","Synthetic item restored locally.")
