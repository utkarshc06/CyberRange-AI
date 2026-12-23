"""Local attribution of an operator-confirmed Windows exercise. No network or event creation."""
from contextlib import closing
import json
import sqlite3


def mark_discovery(path, incident, host, confirmed):
    """Match exactly three operator-reviewed (record ID, image stem, UTC) tuples.

    Preserve each indexed copy and keep unrelated observations unclassified.
    """
    if (len(confirmed) != 3 or len({r for r, _, _ in confirmed}) != 3
            or {k for _, k, _ in confirmed} != {"hostname", "whoami", "systeminfo"}):
        raise ValueError("Expected the three distinct reviewed Windows records")
    with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=rw", uri=True)) as db, db:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("BEGIN IMMEDIATE")
        matches = {}
        for key, raw in db.execute("""SELECT key, observation FROM evidence
                                    WHERE incident=? AND rule=6 ORDER BY ts DESC LIMIT 1000""",
                                   (incident,)):
            event = json.loads(raw)
            identity = (event.get("record_id"), event["kind"], event.get("sysmon_utc"))
            if (event["source"] == "main" and event.get("sysmon_event_id") == 1
                    and event["host"] == host.casefold() and identity in confirmed):
                matches[key] = identity
        if set(matches.values()) != set(confirmed):
            raise ValueError("Review does not match stored event identities")
        db.executemany("INSERT OR IGNORE INTO lab_validation(key) VALUES(?)",
                       [(key,) for key in matches])
        return db.total_changes

