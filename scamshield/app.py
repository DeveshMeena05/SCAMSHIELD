import json
from contextlib import asynccontextmanager
from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session
from scamshield.db import init_db, SessionLocal
from scamshield.models import Finding, Proposal, Audit
from scamshield.demo import seed_demo
from scamshield.services import propose, execute, reject, restore
from scamshield.gmail_connector import (
    GmailSetupError, create_authorization_url, complete_authorization, scan_inbox,
    get_account, disconnect,
)
from googleapiclient.errors import HttpError
from urllib.parse import urlencode
@asynccontextmanager
async def lifespan(app):
    init_db()
    yield
app=FastAPI(title="ScamShield Desktop", lifespan=lifespan)
templates=Jinja2Templates(directory=str(__import__("pathlib").Path(__file__).parent/"templates"))
templates.env.filters["fromjson"] = lambda value: json.loads(value or "[]")
def get_db():
    db=SessionLocal()
    try: yield db
    finally: db.close()
@app.get("/",response_class=HTMLResponse)
def home(request:Request,db:Session=Depends(get_db)):
    fs=db.query(Finding).order_by(Finding.risk_score.desc()).all()
    ps=db.query(Proposal).filter_by(state="pending").all()
    audits=db.query(Audit).order_by(Audit.id.desc()).limit(8).all()
    stats={"total":len(fs),"active":sum(f.status=="active" for f in fs),"high":sum(f.status=="active" and f.risk_score>=55 for f in fs),"pending":len(ps)}
    return templates.TemplateResponse(request=request,name="dashboard.html",context={"account":get_account(),"findings":fs,"proposals":ps,"audits":audits,"stats":stats,"notice":request.query_params.get("notice", ""),"gmail_connected":__import__("pathlib").Path(__import__("scamshield.gmail_connector", fromlist=["TOKEN_FILE"]).TOKEN_FILE).is_file()})

@app.get("/gmail/connect")
def gmail_connect():
    try:
        return RedirectResponse(create_authorization_url(), status_code=302)
    except GmailSetupError as e:
        return RedirectResponse("/?" + urlencode({"notice": str(e)}), status_code=303)

@app.get("/gmail/oauth2callback")
def gmail_oauth_callback(code: str | None = None, state: str | None = None, error: str | None = None):
    if error:
        return RedirectResponse("/?" + urlencode({"notice": "Google authorization was cancelled or denied."}), status_code=303)
    if not code or not state:
        return RedirectResponse("/?" + urlencode({"notice": "Google OAuth callback was missing required parameters."}), status_code=303)
    try:
        complete_authorization(code, state)
        return RedirectResponse("/?" + urlencode({"notice": "Gmail connected. Use Scan Gmail to check recent inbox messages."}), status_code=303)
    except Exception as e:
        # Keep details in the local UI, but do not log tokens or authorization codes.
        return RedirectResponse("/?" + urlencode({"notice": f"Gmail connection failed: {e}"}), status_code=303)

@app.post("/gmail/disconnect")
def gmail_disconnect():
    disconnect()
    return RedirectResponse("/?" + urlencode({"notice": "Gmail disconnected."}), status_code=303)

@app.post("/gmail/scan")
def gmail_scan(db: Session = Depends(get_db)):
    try:
        result = scan_inbox(db)
        message = (f"Gmail scan complete: checked {result['scanned']} messages; "
                   f"added {result['imported']} alerts; updated {result['updated']} existing alerts.")
    except GmailSetupError as e:
        message = str(e)
    except HttpError as e:
        message = f"Gmail API error ({getattr(e, 'status_code', 'unknown status')}). Check Gmail API and OAuth setup."
    except Exception as e:
        message = f"Gmail scan failed: {e}"
    return RedirectResponse("/?" + urlencode({"notice": message}), status_code=303)

@app.post("/demo/seed")
def seed(db:Session=Depends(get_db)):
    return RedirectResponse("/",status_code=303) if seed_demo(db)>=0 else RedirectResponse("/",status_code=303)
@app.post("/findings/{fid}/propose")
def create_proposal(fid:int,db:Session=Depends(get_db)):
    f=db.get(Finding,fid)
    if not f: raise HTTPException(404,"Finding not found")
    try: propose(db,f)
    except ValueError as e: raise HTTPException(400,str(e))
    return RedirectResponse("/",status_code=303)
@app.post("/proposals/{pid}/approve")
def approve(pid:int,db:Session=Depends(get_db)):
    p=db.get(Proposal,pid)
    if not p: raise HTTPException(404,"Proposal not found")
    try: execute(db,p)
    except ValueError as e: raise HTTPException(400,str(e))
    return RedirectResponse("/",status_code=303)
@app.post("/proposals/{pid}/reject")
def decline(pid:int,db:Session=Depends(get_db)):
    p=db.get(Proposal,pid)
    if not p: raise HTTPException(404,"Proposal not found")
    try: reject(db,p)
    except ValueError as e: raise HTTPException(400,str(e))
    return RedirectResponse("/",status_code=303)
@app.post("/findings/{fid}/restore")
def undo(fid:int,db:Session=Depends(get_db)):
    f=db.get(Finding,fid)
    if not f: raise HTTPException(404,"Finding not found")
    try: restore(db,f)
    except ValueError as e: raise HTTPException(400,str(e))
    return RedirectResponse("/",status_code=303)
@app.get("/api/findings")
def api_findings(db:Session=Depends(get_db)):
    return [{"id":f.id,"source":f.source,"sender":f.sender,"subject":f.subject,"classification":f.classification,
      "risk_score":f.risk_score,"status":f.status,"reasons":json.loads(f.reasons_json)} for f in db.query(Finding).all()]