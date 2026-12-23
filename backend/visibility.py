"""Read-only visibility check. Never dispatch saved searches."""
from .intelligence import RULES, ALERTS
from .splunk_client import SplunkError
from .serve import login



def inventory(client):
    rows, total = client._page("/servicesNS/-/-/saved/searches", 0)
    print("Visible saved searches", total, "inspected", len(rows))
    for row in rows:
        name = row["name"]
        fields = row["content"]
        if name in RULES.values() or name in ALERTS.values():
            print(name, {k: str(fields.get(k)) in ("1","True") for k in
                         ("disabled","is_scheduled","alert.track")})
    print("Visible fired triggers", sum(1 for _ in client.fired()))


if __name__ == "__main__":
    try:
        inventory(login())
    except SplunkError as exc:
        raise SystemExit(str(exc))


