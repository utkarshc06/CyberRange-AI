"""SQLite extension for direct evidence. Fired triggers retain their own provenance."""
from contextlib import closing
import json
import math
from statistics import median
import sqlite3
import time

from .intelligence import RULES, ALERTS, assess, detect_events, normalize, relationship, native_identity, partition_events
from .splunk_client import SplunkError
from .queries import INDEXES


def migrate(db):
    db.execute("""CREATE TABLE IF NOT EXISTS evidence (
        key TEXT PRIMARY KEY, incident INTEGER NOT NULL REFERENCES incidents(id),
        rule INTEGER NOT NULL, ts INTEGER NOT NULL, observation TEXT NOT NULL,
        inference TEXT)""")
    db.execute("""CREATE TABLE IF NOT EXISTS lab_validation (
        key TEXT PRIMARY KEY REFERENCES evidence(key))""")
    db.execute("CREATE INDEX IF NOT EXISTS timeline ON evidence(incident,ts,key)")
    db.execute("CREATE INDEX IF NOT EXISTS by_time ON evidence(ts)")
    db.execute("""CREATE INDEX IF NOT EXISTS sysmon_native ON evidence(
        json_extract(observation,'$.host'), json_extract(observation,'$.record_id'),
        json_extract(observation,'$.sysmon_utc'), json_extract(observation,'$.kind'), ts, key)
        WHERE rule=6""")
    db.execute("""CREATE INDEX IF NOT EXISTS powershell_native ON evidence(
        json_extract(observation,'$.host'), json_extract(observation,'$.record_id'),
        json_extract(observation,'$.sysmon_utc'), json_extract(observation,'$.process_name'), ts, key)
        WHERE rule=3""")
    db.execute("CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, started INTEGER)")


def ingestion_delay(rows, *, breakdown=False):
    """Paired timestamps from this export only. Keep skew out of latency statistics."""
    delays = []
    negative = subsecond = 0
    for row in rows:
        try:
            indexed = float(row["indexed_epoch"])
            delay = indexed - float(row["epoch"])
        except (KeyError, ValueError, TypeError, OverflowError):
            continue
        if not math.isfinite(delay) or indexed <= 0:
            continue
        if delay < 0:
            negative += 1
            subsecond += int(delay > -1)
        else:
            delays.append(delay)
    result = dict(samples=len(delays), negative=negative,
                median_seconds=round(median(delays), 2) if delays else None,
                max_seconds=round(max(delays), 2) if delays else None)
    if breakdown:
        result.update(negative_subsecond=subsecond, negative_at_least_second=negative-subsecond,
                      missing=len(rows)-len(delays)-negative)
    return result


def scan(path, source, window=300, *, cache=None):
    if not 1 <= window <= 900:
        raise ValueError("Invalid correlation window")
    now = int(time.time())
    with closing(sqlite3.connect(path)) as db, db:
        changed = db.execute("""INSERT INTO scans VALUES(1,?)
            ON CONFLICT(id) DO UPDATE SET started=excluded.started
            WHERE started<=excluded.started-300""", (now,)).rowcount
        if not changed:
            raise SplunkError("Direct search cooldown active")
    rows = source.evidence()
    try:
        recent = {k: e for k, e in (cache or {}).items() if now-900 <= e["ts"] <= now}
        native = []
        for row in rows:
            event = normalize(row)
            if event and (identity := native_identity(event)):
                native.append(identity)
            if event:
                recent[event["key"]] = event
        hits, logins = detect_events(recent.values())
        if cache is not None:
            cache.clear()
            cache.update(recent)
    except (ValueError, KeyError, TypeError, OverflowError):
        raise SplunkError("Invalid evidence fields") from None
    candidates = [e for e in recent.values() if native_identity(e)]
    created, added = _persist(path, hits, logins, window, candidates)
    return dict(rows=len(rows), at_cap=len(rows)==300, matches=len(hits),
                candidates_by_index={k: sum(r["index"]==k for r in rows) for k in INDEXES},
                ingestion_delay=ingestion_delay(rows),
                delay_by_index={k: ingestion_delay([r for r in rows if r["index"] == k],
                                                   breakdown=True) for k in INDEXES},
                native_rows=len(native), unique_native=len(set(native)),
                native_duplicates=len(native)-len(set(native)),
                unique_candidates=len({r["event_id"] for r in rows}),
                retained=len(cache) if cache is not None else None,
                created=created, new_observations=added)


def reviewed_identity(incident, rule, event):
    if rule == 6 and (identity := native_identity(event)):
        return incident, *identity


def stored_execution(db, rule, identity):
    # Only fixed expressions matching the two partial indexes can enter SQL.
    field = "process_name" if rule == 3 else "kind"
    return db.execute(f"""SELECT incident, observation,
            EXISTS(SELECT 1 FROM lab_validation WHERE key=evidence.key)
            FROM evidence WHERE rule=? AND json_extract(observation,'$.host')=?
            AND json_extract(observation,'$.record_id')=?
            AND json_extract(observation,'$.sysmon_utc')=?
            AND json_extract(observation,'$.{field}')=?
            AND json_extract(observation,'$.source')='main'
            AND json_extract(observation,'$.sysmon_event_id')=1
            ORDER BY ts,key LIMIT 1""", (rule, *identity)).fetchone()


def restore_native(db, hits, candidates, target):
    """Anchor replays to stored executions even after the collector restarts."""
    pending = {e["key"]: e for rule, group in hits if rule == target for e in group}
    pending.update((e["key"], e) for e in candidates
                   if (e["kind"] == "powershell") == (target == 3))
    added = 0
    originals = {}
    for key, event in list(pending.items()):
        identity = native_identity(event)
        if not identity:
            continue
        prior = stored_execution(db, target, identity)
        if not prior:
            continue
        incident, data, lab = prior
        original = json.loads(data)
        originals[original["key"]] = original
        del pending[key]
        if key == original["key"]:
            continue
        inserted = db.execute("""INSERT INTO evidence VALUES(?,?,?,?,?,NULL)
            ON CONFLICT(key) DO NOTHING""", (key, incident, target, event["ts"], json.dumps(event)))
        if inserted.rowcount:
            added += 1
            if lab and target == 6:
                db.execute("INSERT INTO lab_validation(key) VALUES(?)", (key,))
    if originals:
        # Re-evaluate mixed groups using stored times. Copies alone cannot fire.
        groups, _ = detect_events([*originals.values(), *pending.values()])
        hits[:] = [(rule, group) for rule, group in hits if rule != target]
        hits.extend((rule, group) for rule, group in groups
                    if any(e["key"] not in originals for e in group))
    return added


def persist(path, hits, logins, window):
    return _persist(path, list(hits), logins, window, ())


def _persist(path, hits, logins, window, candidates):
    """Update the scan-local hit list so telemetry excludes replay-only groups."""
    if not hits and not logins and not candidates:
        return 0, 0
    created = added = 0
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("BEGIN IMMEDIATE")
        added = sum(restore_native(db, hits, candidates, rule) for rule in (3, 6))
        if not hits and not logins:
            return 0, added
        times = [e["ts"] for _, group in hits for e in group] + [e["ts"] for e in logins]
        recent = {}
        reviewed = set()
        for incident, rule, data, lab in db.execute("""SELECT incident,rule,observation,
                EXISTS(SELECT 1 FROM lab_validation v WHERE v.key=evidence.key) FROM evidence
                WHERE ts BETWEEN ? AND ? ORDER BY ts DESC,key LIMIT 5000""",
                (min(times)-max(window, 300), max(times)+max(window, 300))):
            previous = json.loads(data)
            # A late indexed copy must not bridge unrelated correlation windows.
            if rule in (3, 6) and (native := native_identity(previous)):
                prior = stored_execution(db, rule, native)
                if prior and json.loads(prior[1])["key"] != previous["key"]:
                    continue
            recent.setdefault(incident, []).append((rule, previous))
            if lab and (identity := reviewed_identity(incident, rule, previous)):
                reviewed.add(identity)

        def attach(rule, group):
            nonlocal created, added
            evidence = group
            if rule in (3, 6):
                group, _ = partition_events(group)
            incident = None
            inference = None
            for event in evidence:
                old = db.execute("SELECT incident FROM evidence WHERE key=?", (event["key"],)).fetchone()
                if old:
                    incident = old[0]
                    break
            if incident is None and rule != 7:
                best = None
                for candidate, previous in recent.items():
                    for prior_rule, prior in previous:
                        if not prior_rule or prior_rule == 7:
                            continue
                        for event in group:
                            # Source-IP throttle for repeated web detections.
                            span = max(300, window) if rule == prior_rule == 5 else window
                            fields = relationship(prior, event, span)
                            if not fields:
                                continue
                            delta = event["ts"] - prior["ts"]
                            rank = (len(fields), -abs(delta), -candidate)
                            if best is None or rank > best:
                                incident, best = candidate, rank
                                inference = dict(anchor=prior["key"], related=event["key"],
                                                 shared=fields, seconds=delta, window=span)
            if incident is None:
                if not rule:
                    return
                incident = db.execute("INSERT INTO incidents(sid,rule,triggered) VALUES(?,?,?)",
                                      ("direct:"+group[0]["key"], RULES[rule], group[-1]["ts"])).lastrowid
                created += 1
            for event in evidence:
                changed = db.execute("""INSERT INTO evidence VALUES(?,?,?,?,?,?)
                    ON CONFLICT(key) DO NOTHING""",
                    (event["key"], incident, rule, event["ts"], json.dumps(event),
                     json.dumps(inference) if inference and inference["related"] == event["key"] else None))
                if changed.rowcount:
                    # Re-indexing changes the Splunk fingerprint, not the reviewed Windows event.
                    if reviewed_identity(incident, rule, event) in reviewed:
                        db.execute("INSERT INTO lab_validation(key) VALUES(?)", (event["key"],))
                    added += 1
                    if rule not in (3, 6) or event in group:
                        recent.setdefault(incident, []).append((rule, event))
            db.execute("UPDATE incidents SET triggered=max(triggered,?) WHERE id=?",
                       (group[-1]["ts"], incident))

        for rule, group in sorted(hits, key=lambda h: h[1][0]["ts"]):
            attach(rule, group)
        for login in logins:
            attach(0, [login])
    return created, added


def observations(db, incident, limit, offset=0, descending=False):
    order = "DESC" if descending else "ASC"
    rows = db.execute(f"""SELECT rule,observation,inference,
        EXISTS(SELECT 1 FROM lab_validation v WHERE v.key=evidence.key) FROM evidence WHERE incident=?
        ORDER BY ts {order},key {order} LIMIT ? OFFSET ?""", (incident, limit, offset))
    return [dict(**json.loads(data), detection=RULES.get(rule), authorized_lab=bool(lab),
                 inferred_link=json.loads(link) if link else None) for rule, data, link, lab in rows]


def investigation(path, incident):
    with closing(sqlite3.connect(path)) as db:
        events = observations(db, incident["id"], 1001, descending=True)
    truncated = len(events) > 1000
    events = events[:1000][::-1]
    risk = assess(events)
    if events and not truncated and all(e["authorized_lab"] for e in events):
        risk["assessment"] = "Authorized lab validation. No confirmed compromise."
    if not events:
        risk = dict(score=None, level=None, factors={}, techniques=[],
                    assessment="Lab validation" if incident["rule"] == ALERTS[7] else
                    "Fired alert only. Underlying behavior unverified.")
    identities = [identity for e in events if (identity := native_identity(e))]
    copies = None
    if len(identities) > len(set(identities)):
        copies = (f"{len(identities)} indexed observations represent {len(set(identities))} "
                  "distinct Sysmon records. Risk counts each native execution once. "
                  f"Indexed scoring on this same evidence: {risk['indexed_comparison']['score']}/100. "
                  f"Native scoring: {risk['score']}/100.")
    counts = dict(indexed=len(events), native_rows=len(identities),
                  unique_native=len(set(identities)),
                  native_duplicates=len(identities)-len(set(identities)))
    links = [e["inferred_link"] for e in events if e["inferred_link"]]
    return dict(incident=incident, origin="direct" if events else "fired",
                risk=risk, event_counts=counts, indexed_copies=copies, inferred_links=links, observed=events, truncated=truncated)
