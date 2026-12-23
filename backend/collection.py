"""Schedule sequential, bounded collection. Dashboard reads never contact Splunk."""
import asyncio
from contextlib import closing
from datetime import datetime, timezone
import re
import sqlite3
import time

from .evidence import scan
from .queries import INDEXES
from .splunk_client import SplunkError


def telemetry(counts, basis):
    total = sum(counts.values())
    return dict(total=total, counts={k: counts.get(k) for k in INDEXES},
                per_second=round(total/900, 3), basis=basis, seconds=900)


def record_sample(state, counts, basis, now):
    sample = telemetry(counts, basis)
    state["telemetry"] = dict(**sample, last_success=now)
    point = dict(ts=now, total=sample["total"], counts=sample["counts"])
    state["history"] = [*state.get("history", [])[-23:], point]


def failure(exc):
    if not isinstance(exc, SplunkError):
        return "SQLite error"
    message = str(exc)
    if message in {"Timed out", "Unavailable", "Direct search cooldown active",
                   "Invalid evidence fields", "Splunk transport failed. Check host, port, network and TLS.",
                   "TLS verification failed. Check CA trust and certificate hostname.",
                   "Splunk connection or read timed out."}:
        return message
    status = re.match(r"(?:Fired alert request failed \()?HTTP ([1-5][0-9]{2})\b", message)
    return "HTTP " + status[1] if status else "Splunk request failed"


async def collect(store, source, interval, direct, window, state, stop):
    cache = {}
    due = time.monotonic()
    if direct:
        with closing(sqlite3.connect(store.path)) as db:
            row = db.execute("SELECT started FROM scans WHERE id=1").fetchone()
        delay = max(0, min(300, row[0]+300-time.time())) if row else 0
        due += delay
        state["direct"] = dict(next_search=int(time.time()+delay))
    fired_due = time.monotonic()
    while not stop.is_set():
        if time.monotonic() >= fired_due:
            try:
                seen, added = await asyncio.to_thread(store.ingest, source)
                state.update(status="ok", last_success=datetime.now(timezone.utc).isoformat(),
                             retrieved=seen, inserted=added)
            except (SplunkError, sqlite3.Error) as exc:
                state.update(status=failure(exc), retrieved=None, inserted=None)
            fired_due = time.monotonic()+interval
        if direct and time.monotonic() >= due and not stop.is_set():
            info = state["direct"]
            info.update(running=True, next_search=None, last_attempt=int(time.time()))
            try:
                result = await asyncio.to_thread(scan, store.path, source, window, cache=cache)
                info.update(result, error=None, last_success=int(time.time()))
            except (SplunkError, sqlite3.Error) as exc:
                info.update(error=failure(exc))
            info["running"] = False
            if not info.get("error") and not stop.is_set():
                try:
                    counts = await asyncio.to_thread(source.telemetry_counts)
                    record_sample(state, counts, source.count_basis, int(time.time()))
                except SplunkError as exc:
                    state.setdefault("telemetry", {})["error"] = failure(exc)
            due = time.monotonic()+300
            info["next_search"] = int(time.time()+300)
        wake = min(fired_due, due) if direct else fired_due
        try:
            await asyncio.wait_for(stop.wait(), max(0.001, wake-time.monotonic()))
        except TimeoutError:
            pass

