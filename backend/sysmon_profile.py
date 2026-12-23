"""Explicit read-only metadata check. Never emit raw rows, paths or credentials."""
from datetime import datetime, timezone
import re
import time

from .serve import login
from .splunk_client import SplunkError


def label(value):
    if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.:/\\ -]{1,100}", value):
        return value
    return "-"


def profile(rows, start, end):
    if not rows:
        print("No matching metadata in this bounded sample.")
        return
    server = int(float(rows[0]["server"]))
    print("Server clock minus client (seconds, request bounds)",
          round(server-end,1), round(server-start,1))
    print("Sampled records", sum(int(r["count"]) for r in rows))
    for r in rows:
        newest = float(r["newest"])
        indexed = float(r["last_index"])
        print("Group", *(label(r.get(k)) for k in
              ("host","computer","sourcetype","fmt","category","candidate")),
              "count",int(r["count"]), "EventCode",label(r.get("code_sample")),
              "EventID",label(r.get("id_sample")), "old/new extracted",
              int(r["old_extracted"]), int(r["extracted"]),
              "latest event UTC",datetime.fromtimestamp(newest,timezone.utc).isoformat(),
              "latest index age seconds",round(server-indexed),
              "event age seconds",round(server-newest))
        if r.get("utc_sample"):
            try:
                parsed = datetime.fromisoformat(r["utc_sample"].strip()).replace(tzinfo=timezone.utc)
                print("Latest embedded Sysmon UTC sample", parsed.isoformat())
            except ValueError:
                print("Unparsed Sysmon time")


if __name__ == "__main__":
    try:
        client = login()
        start = time.time()
        rows = client.sysmon_profile()
        profile(rows, start, time.time())
    except SplunkError as exc:
        raise SystemExit(str(exc))
    except (KeyError, TypeError, ValueError, OverflowError, OSError):
        raise SystemExit("Unexpected metadata format") from None


