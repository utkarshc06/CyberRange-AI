"""Bounded dashboard snapshot. Times are latest incident activity."""
from contextlib import closing
from pathlib import Path
import sqlite3
import time
from typing import Literal

from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .evidence import observations
from .intelligence import assess, RULES, ALERTS, TECHNIQUES

DIST = Path(__file__).resolve().parents[1] / "frontend" / "dist"


def snapshot(path, hours):
    end = int(time.time())
    start = end-hours*3600
    items = []
    with closing(sqlite3.connect(path)) as db:
        db.execute("BEGIN")
        rows = db.execute("""SELECT id,rule,triggered,status FROM incidents WHERE triggered BETWEEN ? AND ?
                           ORDER BY triggered DESC,id DESC LIMIT 101""", (start,end)).fetchall()
        for iid, name, ts, status in rows[:100]:
            events = observations(db, iid, 1001, descending=True)
            risk = assess(events[:1000][::-1]) if events else {}
            items.append(dict(id=iid, rule=name if name in (*ALERTS.values(), *RULES.values())
                              else "Other fired alert", triggered=ts, status="New" if status == "open" else status,
                              origin="direct" if events else "fired", score=risk.get("score"),
                              level=risk.get("level"), count=min(1000,len(events)),
                              detections=sorted({e["detection"] for e in events[:1000] if e["detection"]}),
                              techniques=[t["id"] for t in risk.get("techniques", [])],
                              authorized_lab=bool(events) and len(events)<=1000 and
                                  all(e["authorized_lab"] for e in events),
                              limited=len(events)>1000))
    return dict(start=start, end=end, items=items, truncated=len(rows)>100)


def install_dashboard(app, path, demo=False):
    @app.get("/dashboard")
    def dashboard(hours: Literal["24","168","720"]="24"):
        return dict(**snapshot(path, int(hours)), mode="demo" if demo else "live",
                    coverage=[dict(id=t, name=n) for t,n in TECHNIQUES.values()])

    if (DIST/"index.html").is_file():
        app.mount("/assets", StaticFiles(directory=DIST/"assets"), name="assets")

        @app.get("/", include_in_schema=False)
        def home():
            return FileResponse(DIST/"index.html", headers={
                "Cache-Control": "no-store",
                "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                "object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"})


