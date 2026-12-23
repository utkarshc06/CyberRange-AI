"""Read only Splunk's retained fired alerts, across permitted namespaces."""
import json
import http.client
from urllib.parse import quote

from .splunk_client import SplunkClient, SplunkError

ROOT = "/servicesNS/-/-/alerts/fired_alerts"


class AlertClient(SplunkClient):
    def _page(self, path, offset):
        conn = self._connection(self.host, self.port, timeout=self.timeout, context=self._context)
        try:
            conn.request("GET", f"{path}?output_mode=json&count=100&offset={offset}",
                         headers={"Authorization": "Basic " + self._token})
            response = conn.getresponse()
            if response.status != 200:
                raise SplunkError(f"Fired alert request failed (HTTP {response.status})")
            body = response.read(2097153)
            if len(body) > 2097152:
                raise SplunkError("Alert response exceeds limit")
            data = json.loads(body)
            if data.get("messages") and any(
                m.get("type") != "INFO" for m in data["messages"]
            ):
                raise SplunkError("Splunk reported a fired alert warning")
            rows = data["entry"]
            if not isinstance(rows, list):
                raise ValueError
            return rows, int(data["paging"]["total"])
        except (OSError, http.client.HTTPException, ValueError, KeyError, AttributeError, TypeError):
            raise SplunkError("Alert transport or response error") from None
        finally:
            conn.close()

    def _entries(self, path):
        offset = 0
        expected = None
        while True:
            rows, total = self._page(path, offset)
            if (not 0 <= total <= 10000 or len(rows) > 100 or offset+len(rows) > total
                    or (expected is not None and total != expected)):
                raise SplunkError("Unstable or oversized alert pagination")
            expected = total
            yield from rows
            offset += len(rows)
            if offset >= total:
                break
            if not rows or offset >= 100000:
                raise SplunkError("Incomplete alert pagination")

    def fired(self):
        try:
            names = {item["name"] for item in self._entries(ROOT)}
            for name in sorted(names - {"-"}):
                if not name or name in (".", "..") or "/" in name or "\\" in name:
                    raise ValueError
                for item in self._entries(ROOT + "/" + quote(name, safe="")):
                    row = item["content"]
                    sid = row["sid"]
                    triggered = int(row["trigger_time"])
                    if not isinstance(sid, str) or not sid or triggered <= 0:
                        raise ValueError
                    yield sid, name, triggered
        except (ValueError, TypeError, KeyError, AttributeError):
            raise SplunkError("Invalid fired alert fields") from None

