"""Search-only Splunk Enterprise integration."""

import base64
import http.client
import json
import math
import os
import ssl
from urllib.parse import urlencode, urlsplit

from .lab_tls import ADDRESS, USERNAME, LabConnection, lab_context
from .queries import EVENT_COUNTS, INDEXES, SYSMON_EVIDENCE, INGESTION, SYSMON_PROFILE


class SplunkError(Exception):
    """Safe CLI error without credentials or server response text."""


class _ExportFailure(SplunkError):
    pass


def required(key):
    value = os.getenv(key)
    if not value:
        raise SplunkError(f"Set {key} before connecting.")
    return value


def _parse_counts(body):
    counts = {}
    try:
        for line in body.splitlines():
            if not line.strip():
                continue
            item = json.loads(line)
            if "error" in item or any(
                msg.get("type", "").upper() not in ("INFO", "DEBUG")
                for msg in item.get("messages", [])
            ):
                raise SplunkError("Splunk reported a search warning or error. Check permissions and SPL.")
            if item.get("preview") or ("result" not in item and item.get("messages")):
                continue
            row = item["result"]
            name = row["index"]
            value = str(row["count"])
            if name not in INDEXES or name in counts or not value.isdecimal():
                raise ValueError
            counts[name] = int(value)
    except (KeyError, ValueError, TypeError, AttributeError, RecursionError):
        raise SplunkError("Invalid Splunk export response.") from None
    return counts


class SplunkClient:
    def __init__(self, *, lab=False, lab_password=None):
        if lab_password is not None and (not lab or not lab_password):
            raise SplunkError("Invalid lab authentication settings.")
        try:
            url = urlsplit(f"https://{ADDRESS}:8089" if lab_password is not None else required("SPLUNK_URL"))
            if (url.scheme != "https" or not url.hostname or url.netloc.endswith(":")
                    or url.username is not None or url.path not in ("", "/")
                    or url.query or url.fragment or url.port == 0):
                raise ValueError
            self.host = url.hostname
            self.port = url.port or 8089
            self.timeout = float(os.getenv("SPLUNK_TIMEOUT_SECONDS", "15"))
            if not math.isfinite(self.timeout) or not 0 < self.timeout <= 300:
                raise ValueError
        except ValueError:
            raise SplunkError("Check HTTPS SPLUNK_URL and positive timeout up to 300 seconds.") from None

        user = USERNAME if lab_password is not None else required("SPLUNK_USERNAME")
        password = lab_password if lab_password is not None else required("SPLUNK_PASSWORD")
        if ":" in user:
            raise SplunkError("Invalid SPLUNK_USERNAME.")
        self._token = base64.b64encode(f"{user}:{password}".encode()).decode("ascii")
        try:
            self._connection = LabConnection if lab else http.client.HTTPSConnection
            self._context = lab_context() if lab else ssl.create_default_context(cafile=os.getenv("SPLUNK_CA_FILE") or None)
        except (OSError, ValueError):
            raise SplunkError("Cannot load TLS trust store. Check SPLUNK_CA_FILE.") from None

    @staticmethod
    def _request(search, earliest, latest="now"):
        params = dict(search=search, earliest_time=earliest, latest_time=latest, output_mode="json")
        if search != EVENT_COUNTS:
            params["max_time"] = 20
        return params

    def event_counts(self, *, history=False):
        params = self._request(EVENT_COUNTS, "-7d" if history else "-15m")
        try:
            return self._post(params)
        except _ExportFailure as exc:
            print(f"Export failed ({exc}). Trying one-shot search.")
            return self._post(dict(params, exec_mode="oneshot"))

    count_basis = "index_time"

    def telemetry_counts(self):
        return self._post(self._request(INGESTION, "-1h"))

    def sysmon_profile(self):
        return self._post(self._request(SYSMON_PROFILE, "-7h", "+7h"))

    def evidence(self):
        return self._post(self._request(SYSMON_EVIDENCE, "-15m"))

    def _post(self, params):
        counts = [self._request(EVENT_COUNTS, start) for start in ("-15m", "-7d")]
        allowed = [*counts, *(dict(p, exec_mode="oneshot") for p in counts),
                   self._request(INGESTION, "-1h"), self._request(SYSMON_PROFILE, "-7h", "+7h"),
                   self._request(SYSMON_EVIDENCE, "-15m")]
        if params not in allowed:
            raise SplunkError("Unreviewed search request.")
        oneshot = "exec_mode" in params
        path = "/services/search/jobs" if oneshot else "/services/search/v2/jobs/export"
        form = urlencode(params)
        conn = self._connection(
            self.host, self.port, timeout=self.timeout, context=self._context
        )
        try:
            conn.request("POST", path, body=form, headers={
                "Authorization": "Basic " + self._token,
                "Content-Type": "application/x-www-form-urlencoded",
            })
            response = conn.getresponse()
            if response.status != 200:
                if response.status == 500 and self._connection is LabConnection:
                    body = response.read(8192).lower()
                    if (b"the admin on this account has requested that you change your password" in body
                            or b"password change required" in body):
                        raise SplunkError("HTTP 500. Splunk reports an account password change requirement.")
                    if b"password" in body:
                        raise SplunkError("HTTP 500. Unclassified password-related response.")
                    tags = ("disk", "space", "permission", "capability", "license", "disabled",
                            "quota", "concurrent", "dispatch", "user", "role", "index", "auth",
                            "parse", "syntax", "invalid", "expired", "password", "search", "limit")
                    detail = ", ".join(tag for tag in tags if tag.encode() in body)
                    error = _ExportFailure if not oneshot and b"export" in body else SplunkError
                    raise error("HTTP 500 indicators: " + (detail or "unknown"))
                hint = {
                    401: "Check credentials and Basic authentication.",
                    403: "Check search permissions.",
                    404: "Check management port and v2 endpoint support.",
                }.get(response.status, "Check the management endpoint.")
                raise SplunkError(f"HTTP {response.status}. {hint}")
            body = response.read(2097153)
            if len(body) > 2097152:
                raise SplunkError("Response exceeds local limit")
            if params["search"] == SYSMON_PROFILE:
                return parse_evidence(body, limit=100)
            if params["search"] == SYSMON_EVIDENCE:
                return parse_evidence(body)
            if oneshot:
                try:
                    data = json.loads(body)
                    rows = data["results"]
                    if not isinstance(rows, list) or data.get("preview"):
                        raise ValueError
                    messages = data.get("messages", [])
                    if messages:
                        _parse_counts(json.dumps({"messages": messages}))
                    return _parse_counts("\n".join(json.dumps({"result": row}) for row in rows))
                except (KeyError, ValueError, TypeError):
                    raise SplunkError("Invalid one-shot results.") from None
            return _parse_counts(body)
        except ssl.SSLCertVerificationError:
            raise SplunkError("TLS verification failed. Check CA trust and certificate hostname.") from None
        except TimeoutError:
            raise SplunkError("Splunk connection or read timed out.") from None
        except (OSError, http.client.HTTPException, ValueError):
            raise SplunkError("Splunk transport failed. Check host, port, network and TLS.") from None
        finally:
            conn.close()



def parse_evidence(body, limit=300):
    rows = []
    try:
        for line in body.splitlines():
            if not line.strip():
                continue
            item = json.loads(line)
            if "error" in item or any(m["type"] not in ("INFO", "DEBUG")
                                      for m in item.get("messages", [])):
                raise SplunkError("Evidence export warning or error")
            if item.get("preview") or ("result" not in item and item.get("messages")):
                continue
            row = item["result"]
            if row["index"] not in INDEXES or len(rows) >= limit:
                raise ValueError
            rows.append(row)
    except (KeyError, ValueError, TypeError, AttributeError, RecursionError):
        raise SplunkError("Invalid evidence export") from None
    return rows
