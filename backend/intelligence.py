"""Allowlisted observations and deterministic incident assessment."""
from datetime import datetime, timezone
import ipaddress
import re
from collections import Counter

TECHNIQUES = {
    "powershell": ("T1059.001", "PowerShell"),
    "systeminfo": ("T1082", "System Information Discovery"),
    "whoami": ("T1033", "System Owner/User Discovery"),
    "ipconfig": ("T1016", "System Network Configuration Discovery"),
    "tasklist": ("T1057", "Process Discovery"),
    "service_scan": ("T1046", "Network Service Discovery"),
    "guessing": ("T1110.001", "Password Guessing"),
}
SEVERITY = {"login": 0, "failure": 12, "web_failure": 12, "hostname": 15, "net": 15,
            "service_scan": 25, "powershell": 35, "validation": 0,
            "guessing": 30, "systeminfo": 15, "whoami": 15, "ipconfig": 15, "tasklist": 15}


def clean(value):
    if isinstance(value, str) and re.fullmatch(r"[\w.@$\\-]{1,128}", value) and value != "-":
        return value.casefold()


def address(value):
    try:
        ip = ipaddress.ip_address(str(value))
        return str(getattr(ip, "ipv4_mapped", None) or ip)
    except ValueError:
        return None


def normalize(row):
    index = row["index"]
    ts = int(float(row["epoch"]))
    key = row["event_id"]
    if not 0 < ts < 253402300800 or not re.fullmatch("[a-fA-F0-9]{32}", key):
        raise ValueError
    src = dst = user = kind = None
    host = clean(row.get("host"))
    if index == "main":
        host = clean(row.get("Computer")) or host
        code = str(row.get("EventCode"))
        if code in ("4624", "4625"):
            kind = "login" if code == "4624" else "failure"
            src = address(row.get("IpAddress"))
            user = clean(row.get("TargetUserName"))
        elif code == "1":
            user = clean(row.get("User"))
            image = row.get("proc")
            if image in ("powershell.exe", "pwsh.exe") and str(row.get("ps_flag")) == "1":
                kind = "powershell"
            elif image in ("whoami.exe", "tasklist.exe", "ipconfig.exe", "systeminfo.exe",
                           "hostname.exe", "net.exe"):
                kind = image[:-4]
    elif index == "linux":
        kind = {"Failed password": "failure", "Accepted password": "login",
                "Accepted publickey": "login"}.get(row.get("auth"))
        src, user = address(row.get("peer")), clean(row.get("account"))
    elif index == "web_security":
        src = address(row.get("client"))
        if src:
            kind = "web_failure"
    elif index == "suricata":
        host = None
        src, dst = address(row.get("src_ip")), address(row.get("dest_ip"))
        if str(row.get("sig")) == "1000001":
            kind = "validation"
        elif row.get("proto") == "TCP" and src and dst and str(row.get("dest_port")).isdecimal():
            if 0 < int(row["dest_port"]) <= 65535:
                kind = "service_scan"
    if kind:
        meta = {}
        discovery = str(row.get("discovery")) == "1"
        xml_ps = str(row.get("xml_ps")) == "1"
        if index == "main" and (discovery or xml_ps):
            if (str(row.get("soc_event")) != "1" or code != "1" or discovery == xml_ps
                    or xml_ps != (kind == "powershell")):
                return None
            if xml_ps:
                meta["process_name"] = image
            meta["sysmon_event_id"] = 1
            record = str(row.get("soc_record", ""))
            if (re.fullmatch(r"[0-9]{1,20}", record)
                    and (not xml_ps or (clean(row.get("Computer")) and 0 < int(record) < 2**64))):
                meta["record_id"] = record
            utc = row.get("soc_utc")
            if isinstance(utc, str) and re.fullmatch(r"[0-9 :.-]{19,26}", utc):
                try:
                    stamp = datetime.fromisoformat(utc).replace(tzinfo=timezone.utc)
                    meta["sysmon_utc"] = stamp.isoformat()
                except ValueError:
                    pass
        return dict(**meta, key=key, ts=ts, source=index, kind=kind, src=src, dst=dst,
                    host=host, user=user, port=int(row["dest_port"]) if kind == "service_scan" else None)


def relationship(a, b, window):
    if abs(a["ts"] - b["ts"]) > window or ("validation" in (a["kind"], b["kind"])):
        return []
    matches = [k for k in ("src", "dst", "host", "user") if a[k] and a[k] == b[k]]
    if a["user"] and b["user"] and a["user"] != b["user"] and "src" not in matches:
        return []
    if a["src"] and b["src"] and a["src"] != b["src"] and "user" not in matches:
        return []
    if "login" in (a["kind"], b["kind"]) and (len(matches) < 2 or
            (a["user"] and b["user"] and a["user"] != b["user"])):
        return []
    return matches if set(matches) - {"user"} else []


def assess(events):
    # Historical reports used indexed fingerprints. Keep that comparison explicit.
    if not any(native_identity(e) for e in events):
        return _score(events)
    unique, copies = partition_events(events)
    risk = _score(unique)
    if copies:
        risk["indexed_comparison"] = _score(events)
    return risk


def _score(events):
    kinds = Counter(e["kind"] for e in events)
    attempts = {}
    for e in sorted(events, key=lambda x: x["ts"]):
        if e["kind"] == "failure" and e["src"] and e["user"] and e["host"]:
            key = (e["source"], e["src"], e["host"], e["user"])
            times = attempts.setdefault(key, [])
            times.append(e["ts"])
            if len(times) >= 5 and times[-1]-times[-5] < (900 if e["source"] == "linux" else 300):
                kinds["guessing"] = 1
    techniques = [dict(id=t, name=n, basis=k) for k, (t, n) in TECHNIQUES.items() if k in kinds]
    signals = [e for e in events if SEVERITY[e["kind"]]]
    assets = {e["host"] or e["dst"] for e in signals} - {None}
    sources = {e["source"] for e in signals}
    peak = max(kinds, key=SEVERITY.get, default=None)
    complete = sum(bool((e["host"] or e["dst"]) and (e["user"] or e["src"])) for e in signals)
    factors = {
        "severity": (SEVERITY.get(peak, 0), peak or "no behavioral evidence"),
        "frequency": (min(20, 4 * max(0, len(signals)-1)), f"{len(signals)} signal events"),
        "assets": (min(15, 5 * len(assets)), f"{len(assets)} distinct target identifiers"),
        "corroboration": (min(20, max(0, len(sources)-1)*10), f"{len(sources)} signal sources"),
        "confidence": (10 * complete // max(1, len(signals)), f"{complete} signals with target and actor"),
    }
    score = sum(v for v, _ in factors.values())
    return dict(score=score, level=("Low" if score < 25 else "Medium" if score < 50
                                    else "High" if score < 75 else "Critical"),
                factors={k: dict(points=v, reason=r) for k, (v, r) in factors.items()},
                techniques=techniques, assessment=("Lab validation" if "validation" in kinds else
                "Review required. Authorized activity is possible. Compromise is unconfirmed."))


NAMES = ("SSH Brute Force", "Network Reconnaissance", "Suspicious PowerShell",
         "Windows Failed Login", "Web Brute Force", "System Discovery", "Custom Suricata Alert")
RULES = {i: f"SOC-{i:03} - {name}" for i, name in enumerate(NAMES, 1)}
ALERTS = {i: name.replace("SOC-", "ALERT-") for i, name in RULES.items()}


def detect(rows):
    """One 15 minute export. Use sliding five-minute spans and suppress overlaps."""
    unique = {}
    for row in rows:
        event = normalize(row)
        if event:
            unique[event["key"]] = event
    return detect_events(unique.values())


def native_identity(event):
    """Use only complete Sysmon process identities, never a partial record number."""
    if (event.get("source") == "main" and event.get("sysmon_event_id") == 1
            and event.get("host") and event.get("record_id") and event.get("sysmon_utc")):
        process = event["kind"]
        if process == "powershell":
            process = event.get("process_name")
            if process not in ("powershell.exe", "pwsh.exe"):
                return None
        return event["host"], event["record_id"], event["sysmon_utc"], process


def partition_events(observations):
    """Keep the earliest event time and a stable fingerprint for each execution."""
    representatives, copies = {}, {}
    for event in sorted(observations, key=lambda e: (e["ts"], e["key"])):
        identity = native_identity(event) or event["key"]
        if identity in representatives:
            copies.setdefault(representatives[identity]["key"], []).append(event)
        else:
            representatives[identity] = event
    return list(representatives.values()), copies


def detect_events(observations):
    events, copies = partition_events(observations)
    groups = {}
    logins = []
    for e in events:
        kind = e["kind"]
        if kind == "login":
            logins.append(e)
            continue
        if kind == "failure":
            rule = 1 if e["source"] == "linux" else 4
        else:
            rule = {"service_scan": 2, "powershell": 3, "web_failure": 5,
                    "validation": 7}.get(kind, 6)
        entity = {1: e["src"], 2: (e["src"], e["dst"]), 3: e["key"], 4: e["host"],
                  5: e["src"], 6: e["host"], 7: e["key"]}[rule]
        if entity:
            groups.setdefault((rule, entity), []).append(e)
    hits = []
    for (rule, entity), group in groups.items():
        span = 900 if rule == 1 else 300
        field = {2: "port", 6: "kind"}.get(rule, "key")
        threshold = {1: 5, 2: 20, 4: 5, 5: 5, 6: 3}.get(rule, 1)
        last = -1
        for i, event in enumerate(group):
            window = [x for x in group[:i+1] if event["ts"] - x["ts"] < span]
            if len({x[field] for x in window}) < threshold:
                continue
            if window[0]["ts"] <= last:
                previous = hits[-1][1]
                known = {x["key"] for x in previous}
                previous.extend(x for x in window if x["key"] not in known)
            else:
                hits.append((rule, window))
            last = event["ts"]
    # Restore audit evidence only after deciding which windows qualify.
    for rule, group in hits:
        if rule in (3, 6):
            group.extend([copy for e in group for copy in copies.get(e["key"], ())])
    return hits, logins



