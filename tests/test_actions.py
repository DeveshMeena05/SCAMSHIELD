import json
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from scamshield.db import Base
from scamshield.models import Finding
from scamshield.services import propose, execute, reject
def dbsetup():
    e=create_engine("sqlite://",connect_args={"check_same_thread":False}); Base.metadata.create_all(e); return sessionmaker(bind=e)()
def test_approval_workflow():
    db=dbsetup(); f=Finding(source="demo",source_item_id="x",synthetic=True,classification="suspicious",reasons_json=json.dumps([])); db.add(f); db.commit(); db.refresh(f)
    p=propose(db,f); assert f.status=="active" and p.state=="pending"
    execute(db,p); assert f.status=="trashed" and p.state=="executed"
def test_rejection_keeps_item():
    db=dbsetup(); f=Finding(source="demo",source_item_id="y",synthetic=True); db.add(f); db.commit(); db.refresh(f)
    p=propose(db,f); reject(db,p); assert f.status=="active" and p.state=="rejected"
