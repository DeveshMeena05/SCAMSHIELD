import os
from pathlib import Path
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker
path = Path(os.getenv("SCAMSHIELD_DB_PATH", "scamshield.db")).resolve()
engine = create_engine(f"sqlite:///{path.as_posix()}", connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
class Base(DeclarativeBase): pass
def init_db():
    from scamshield.models import Finding, Proposal, Audit
    Base.metadata.create_all(engine)
