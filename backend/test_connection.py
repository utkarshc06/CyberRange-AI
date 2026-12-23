import os
import sys

from .queries import INDEXES

from .splunk_client import SplunkClient, SplunkError


def main():
    lab = sys.argv[1:] == ["--lab"]
    if lab:
        from tkinter.simpledialog import askstring
        os.environ["SPLUNK_URL"] = "https://192.168.19.128:8089"
        os.environ["SPLUNK_USERNAME"] = "cyberrange_api"
        password = askstring("CyberRange AI", "cyberrange_api on 192.168.19.128:8089", show="*")
        if not password:
            return 1
        os.environ["SPLUNK_PASSWORD"] = password
        del password
    try:
        client = SplunkClient(lab=lab)
        counts = client.event_counts()
        history = {}
        if set(INDEXES) - counts.keys():
            print("Checking the last 7 days for index visibility.")
            history = client.event_counts(history=True)
            print("Seven-day counts", history)
    except SplunkError as exc:
        print(f"Connection check failed. {exc}", file=sys.stderr)
        return 1
    finally:
        if lab:
            os.environ.pop("SPLUNK_PASSWORD", None)
    print("Splunk search completed for the last 15 minutes.")
    if not counts:
        print("No final rows returned. Index access remains unconfirmed.")
    for name, count in sorted(counts.items()):
        print(f"{name}: {count}")
    missing = set(INDEXES) - counts.keys() - history.keys()
    if missing:
        print("Unconfirmed indexes", sorted(missing))
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
