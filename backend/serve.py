"""Run with python -m backend.serve. Use --check for a single poll."""
import argparse
from tkinter.simpledialog import askstring

import uvicorn

from .alerts import AlertClient
from .api import create_app, Store, DB
from .splunk_client import SplunkError


def login():
    password = askstring("CyberRange AI", "Search account password for pinned lab server", show="*")
    if not password:
        raise SystemExit(1)
    return AlertClient(lab=True, lab_password=password)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--direct", action="store_true")
    parser.add_argument("--window", type=int, default=300)
    parser.add_argument("--demo", action="store_true")
    args = parser.parse_args()
    if args.demo:
        if args.check or args.direct:
            parser.error("Demo cannot run with live collection")
        from .demo import demo_app
        with demo_app() as app:
            uvicorn.run(app, host="127.0.0.1", port=8766, proxy_headers=False, access_log=False, limit_concurrency=64)
        return 0
    if not 1 <= args.window <= 900:
        parser.error("window must be 1 to 900 seconds")
    source = login()
    if args.check:
        seen, added = Store(DB).ingest(source)
        print(f"Fetched {seen} fired alerts. Created {added} incidents.")
        if args.direct:
            from .evidence import scan
            print("Direct", scan(DB, source, args.window))
    else:
        uvicorn.run(create_app(source, direct=args.direct, window=args.window), host="127.0.0.1", port=8765, proxy_headers=False, access_log=False, limit_concurrency=64)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SplunkError as exc:
        raise SystemExit(str(exc))



