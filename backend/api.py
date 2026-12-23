"""Local read-only incident API with one background polling task."""
import asyncio
from contextlib import asynccontextmanager, closing

from pathlib import Path
import sqlite3

from fastapi import FastAPI, HTTPException, Query
from .local_requests import LocalRequests
from .reviews import history, install_reviews, migrate_reviews

from .collection import collect, telemetry
from .evidence import migrate, investigation, observations
from .reports import report
from fastapi.responses import PlainTextResponse
from .intelligence import RULES, ALERTS


DB = Path(__file__).resolve().parents[1] / "incidents.sqlite3"


class Store:
    def __init__(self, path):
        self.path = path
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY, sid TEXT NOT NULL, rule TEXT NOT NULL,
                triggered INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'open',
                UNIQUE(sid, rule, triggered))""")

            db.execute("CREATE INDEX IF NOT EXISTS recent ON incidents(triggered DESC, id DESC)")

            migrate(db)
            migrate_reviews(db)

    def ingest(self, source):
        alerts = list(source.fired())
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executemany("""INSERT INTO incidents(sid,rule,triggered) VALUES(?,?,?)
                ON CONFLICT(sid,rule,triggered) DO NOTHING""", alerts)
            return len(alerts), db.total_changes

    def read(self, incident_id=None, limit=50, offset=0):
        with closing(sqlite3.connect(self.path)) as db:
            db.row_factory = sqlite3.Row
            query = "SELECT id, rule, triggered, status FROM incidents"
            if incident_id is not None:
                rows = db.execute(query + " WHERE id=?", (incident_id,))
            else:
                rows = db.execute(query + " ORDER BY triggered DESC,id DESC LIMIT ? OFFSET ?",
                                  (limit, offset))
            return [dict(row) for row in rows]


def create_app(source, path=DB, interval=60, *, direct=False, window=300, demo_stats=None):
    store = Store(path)
    state = dict(status="starting", last_success=None, retrieved=None, inserted=None)


    demo = demo_stats is not None
    state["mode"] = "demo" if demo else "live"
    if demo:
        state.update(status="demo", direct=demo_stats,
                     telemetry=telemetry(demo_stats["candidates_by_index"], "synthetic"))

    @asynccontextmanager
    async def lifespan(app):
        if demo:
            yield
            return
        stop = asyncio.Event()
        task = asyncio.create_task(collect(store, source, interval, direct, window, state, stop))
        try:
            yield
        finally:
            stop.set()
            await task

    app = FastAPI(title="CyberRange AI", lifespan=lifespan, openapi_url=None)


    if demo:
        @app.middleware("http")
        async def mark_demo(request, call_next):
            response = await call_next(request)
            response.headers["X-CyberRange-Mode"] = "synthetic-demo"
            response.headers["Cache-Control"] = "no-store"
            return response

    @app.get("/health")
    async def health():
        return state.copy()

    def public_record(row):
        if row["rule"] not in (*RULES.values(), *ALERTS.values()):
            row["rule"] = "Other fired alert"
        if row.get("status") == "open":
            row["status"] = "New"
        return row

    @app.get("/incidents")
    def incidents(limit: int = Query(50, ge=1, le=200),
                  offset: int = Query(0, ge=0, le=10000000)):
        return [public_record(row) for row in store.read(limit=limit, offset=offset)]

    @app.get("/incidents/{incident_id}")
    def incident(incident_id: int):
        if not 0 < incident_id < 2**63 or not (rows := store.read(incident_id)):
            raise HTTPException(404, "Incident not found")
        return public_record(rows[0])

    @app.get("/rules")
    def rules():
        return [{"report": name, "alert": ALERTS[i]} for i, name in RULES.items()]

    @app.get("/detections")
    def detections(limit: int = Query(50, ge=1, le=200),
                   offset: int = Query(0, ge=0, le=10000000)):
        with closing(sqlite3.connect(path)) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute("""SELECT i.id, i.rule, i.triggered, e.rule AS number,
                max(e.ts) AS latest FROM incidents i LEFT JOIN evidence e ON e.incident=i.id
                WHERE e.rule IS NULL OR e.rule>0 GROUP BY i.id,e.rule
                ORDER BY coalesce(latest,i.triggered) DESC,i.id DESC,e.rule LIMIT ? OFFSET ?""",
                (limit, offset))
            return [dict(incident_id=r["id"], rule=RULES.get(r["number"], public_record(dict(r))["rule"]),
                         origin="direct" if r["number"] else "fired",
                         timestamp=r["latest"] or r["triggered"]) for r in rows]

    @app.get("/incidents/{incident_id}/detail")
    def detail(incident_id: int):
        data = investigation(path, incident(incident_id))
        with closing(sqlite3.connect(path)) as db:
            data["reviews"] = history(db, incident_id)
            if data["reviews"]["entries"]:
                data["incident"]["status"] = data["reviews"]["entries"][0]["status"]
        return data

    @app.get("/incidents/{incident_id}/risk")
    def risk(incident_id: int):
        return detail(incident_id)["risk"]

    @app.get("/incidents/{incident_id}/correlations")
    def correlations(incident_id: int, limit: int = Query(50, ge=1, le=200),
                     offset: int = Query(0, ge=0, le=10000000)):
        return detail(incident_id)["inferred_links"][offset:offset+limit]

    @app.get("/incidents/{incident_id}/timeline")
    def timeline(incident_id: int, limit: int = Query(50, ge=1, le=200),
                 offset: int = Query(0, ge=0, le=10000000)):
        record = incident(incident_id)
        with closing(sqlite3.connect(path)) as db:
            events = observations(db, incident_id, limit, offset)
            if not events and not offset:
                return [dict(ts=record["triggered"], kind="fired", detection=record["rule"])]
            return events

    @app.get("/incidents/{incident_id}/report", response_class=PlainTextResponse)
    def generate_report(incident_id: int):
        return PlainTextResponse(("DEMO - SYNTHETIC EVIDENCE ONLY\n" if demo else "") + report(detail(incident_id)), headers={
            "Content-Disposition": f'attachment; filename="incident-{incident_id}.txt"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        })

    install_reviews(app, path)
    from .copilot import install
    install(app, path, detail, demo=demo)
    from .dashboard import install_dashboard
    install_dashboard(app, path, demo=demo)
    app.add_middleware(LocalRequests)
    return app









