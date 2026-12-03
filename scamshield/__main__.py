import sys, uvicorn
from scamshield.db import init_db, SessionLocal
from scamshield.demo import seed_demo
if __name__ == "__main__":
    init_db()
    if len(sys.argv) > 1 and sys.argv[1] == "seed-demo":
        with SessionLocal() as db: print(f"Added {seed_demo(db)} demo findings")
    else:
        uvicorn.run("scamshield.app:app", host="127.0.0.1", port=8765)
