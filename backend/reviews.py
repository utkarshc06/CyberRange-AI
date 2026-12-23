"""Local analyst history. Never copied into evidence, report text or model input."""
from contextlib import closing
import sqlite3
import time
from typing import Literal

from fastapi import HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field


class Review(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)
    status: Literal["New", "Investigating", "Resolved", "False Positive"]
    note: str = Field(default="", max_length=1000)
    revision: int = Field(ge=0, lt=2**63)


def migrate_reviews(db):
    db.execute("""CREATE TABLE IF NOT EXISTS analyst_reviews (
        id INTEGER PRIMARY KEY, incident INTEGER NOT NULL REFERENCES incidents(id),
        recorded INTEGER NOT NULL, status TEXT NOT NULL, note TEXT NOT NULL)""")
    db.execute("CREATE INDEX IF NOT EXISTS review_history ON analyst_reviews(incident,id)")


def history(db, iid):
    rows = db.execute("""SELECT id, recorded, status, note FROM analyst_reviews
                         WHERE incident=? ORDER BY id DESC LIMIT 51""", (iid,))
    entries = [dict(revision=i, recorded=ts, status=status, note=note)
               for i, ts, status, note in rows]
    return dict(entries=entries[:50], truncated=len(entries)>50,
                revision=entries[0]["revision"] if entries else 0)


def install_reviews(app, path):
    @app.post("/incidents/{incident_id}/review")
    def review(incident_id: int, body: Review, request: Request):
        if (request.headers.get("origin") != "http://" + request.headers["host"]
                or request.headers.get("x-soc-review") != "1"):
            raise HTTPException(403, "Local dashboard required")
        if not 0 < incident_id < 2**63:
            raise HTTPException(404, "Incident not found")
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT status FROM incidents WHERE id=?", (incident_id,)).fetchone()
            if not row:
                raise HTTPException(404, "Incident not found")
            latest = history(db, incident_id)
            if body.revision != latest["revision"]:
                raise HTTPException(409, "Review changed")
            if not body.note and body.status == ("New" if row[0]=="open" else row[0]):
                raise HTTPException(422, "Nothing to save")
            db.execute("UPDATE incidents SET status=? WHERE id=?", (body.status, incident_id))
            db.execute("""INSERT INTO analyst_reviews(incident,recorded,status,note)
                          VALUES(?,?,?,?)""", (incident_id, int(time.time()), body.status, body.note))
            return history(db, incident_id)
