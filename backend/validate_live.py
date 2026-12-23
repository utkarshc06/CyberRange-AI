"""Explicit one-pass lab check. Emit aggregate diagnostics only."""
import asyncio
import argparse
import sqlite3
from contextlib import closing
import time

import httpx

from .api import DB, Store, create_app
from .lab_tls import ADDRESS, VALIDATION_SOURCE
from .collection import telemetry
from .evidence import scan
from .intelligence import partition_events
from .serve import login
from .splunk_client import SplunkError


def discovery_sequence(events, since=0):
    by_host = {}
    for e in partition_events(events)[0]:
        if e["ts"] < since or e.get("sysmon_event_id") != 1 or not e.get("host"):
            continue
        if e["kind"] not in {"hostname", "systeminfo", "whoami"}:
            continue
        times = by_host.setdefault(e["host"], {})
        times[e["kind"]] = e["ts"]
        if len(times) == 3 and max(times.values()) - min(times.values()) < 300:
            return True
    return False


async def verify(path, since, icmp=False):
    app = create_app(None, path)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                 base_url="http://localhost") as client:
        snapshot = (await client.get("/dashboard")).raise_for_status().json()
        for item in snapshot["items"]:
            if item["triggered"] < since or item["origin"] != "direct":
                continue
            iid = item["id"]
            url = f"/incidents/{iid}"
            detail = (await client.get(url+"/detail")).raise_for_status().json()
            events = [e for e in detail["observed"] if e["ts"] >= since]
            if icmp:
                if not any(e["kind"]=="validation" and e["dst"]==ADDRESS and
                           e["src"]==VALIDATION_SOURCE for e in events):
                    continue
            elif not discovery_sequence(detail["observed"], since):
                continue
            risk = detail["risk"]
            text = (await client.get(url+"/report")).raise_for_status().text
            answer = (await client.post("/copilot", json={"incident_id":iid,
                          "question":"Explain the risk score"})).raise_for_status().json()
            print("Matching lab observation", dict(incident_id=iid, score=risk["score"],
                  techniques=[t["id"] for t in risk["techniques"]],
                  inferred_links=len(detail["inferred_links"]),
                  dashboard=item["score"]==risk["score"], report=events[0]["key"] in text,
                  copilot=answer.get("factors")==risk["factors"]))
            return True
    print("No matching post-check observation in dashboard snapshot.")
    return False


def main():
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--icmp", action="store_true")
    group.add_argument("--windows", action="store_true")
    args = parser.parse_args()
    store = Store(DB)
    with closing(sqlite3.connect(DB)) as db:
        row = db.execute("SELECT started FROM scans WHERE id=1").fetchone()
    if row and row[0]+300 > time.time():
        raise SystemExit("Collection cooldown active. No activity generated.")
    source = login()
    print("Fired retrieved and inserted", store.ingest(source))
    since = int(time.time())
    if args.icmp:
        print(f"Manually send one approved echo from Kali {VALIDATION_SOURCE} to {ADDRESS}.")
    else:
        print("Manually run hostname.exe, whoami.exe and systeminfo.exe once on the monitored Windows host.")
    input("Press Enter after completing the exercise. ")
    print("Waiting two minutes for forwarding.", flush=True)
    time.sleep(120)
    print("Direct collection", scan(DB, source, cache={}))
    print("Ingestion", telemetry(source.telemetry_counts(), source.count_basis))
    asyncio.run(verify(DB, since, args.icmp))


if __name__ == "__main__":
    try:
        main()
    except SplunkError as exc:
        raise SystemExit(str(exc))
