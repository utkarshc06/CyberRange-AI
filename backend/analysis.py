"""Facts and policy stay local. Models rank only enumerated findings and checks."""
from collections import Counter
import ipaddress
import re

from .intelligence import RULES, ALERTS, partition_events

# Technical interpretation, possible objective, two checks, benign explanation,
# conditional containment and remediation for each rule.
GUIDE = {
    1: ("Multiple SSH password failures share a source.",
        "Someone may be testing credentials.",
        "Compare failures with accepted sign-ins for the same account and address.",
        "Ask the account owner about retries and check scheduled jobs.",
        "A stale automation password can produce repeated retries.",
        "If abuse is verified, seek approval to restrict the affected account.",
        "Correct stale credentials or rotate exposed credentials and review MFA."),
    2: ("TCP connections cover multiple destination ports on one target.",
        "A source may be enumerating exposed services.",
        "Check the destination ports against expected services.",
        "Compare source ownership and timing with authorized inventory scans.",
        "Inventory tools may probe many ports.",
        "If unauthorized scanning is verified, request a targeted access restriction.",
        "Review service exposure and remove unnecessary listeners through change control."),
    3: ("A PowerShell process matched an encoding or Base64 marker. Payload intent is unknown.",
        "An operator may be concealing script content.",
        "Review the parent process and script provenance on the endpoint.",
        "Compare execution time and account with approved administration jobs.",
        "Management scripts may legitimately encode arguments.",
        "If harmful execution is verified, seek approval to isolate the affected endpoint.",
        "Review script signing policy and remove confirmed unauthorized persistence."),
    4: ("Repeated Windows 4625 failures occurred on one host.",
        "An actor may be attempting account access.",
        "Review failure reasons and compare 4624 successes by account.",
        "Check service accounts and the source workstation.",
        "Expired service credentials may cause retries.",
        "If unauthorized access is verified, request revocation of affected sessions.",
        "Update service credentials and review account controls."),
    5: ("Repeated login POST requests returned HTTP 401 from one source.",
        "A client may be testing web credentials.",
        "Review application login outcomes around the failures.",
        "Check for shared proxy addresses and automated tests.",
        "A shared proxy or integration test can aggregate failures.",
        "If abuse is verified, request narrowly scoped login throttling.",
        "Review application MFA and authentication monitoring."),
    6: ("Several distinct discovery programs ran on the same host.",
        "An operator may be gathering system context.",
        "Review the process tree and initiating account.",
        "Check inventory schedules and follow-on activity.",
        "Support scripts may collect the same information.",
        "If unauthorized activity is verified, request review of endpoint isolation.",
        "Review unauthorized tooling and apply least privilege."),
    7: ("Signature 1000001 represents ICMP lab validation.", None,
        "Compare timing with the lab exercise.", "Check the expected sensor and endpoints.",
        "An authorized echo request is expected during validation.",
        "No containment indicated by validation alone.", "Document the validation outcome.")
}


def ref(event, incident_id):
    return dict(incident_id=incident_id, event_id=event["key"], timestamp=event["ts"])


def safe_ip(value):
    try:
        return str(ipaddress.ip_address(str(value).split("%")[0]))
    except ValueError:
        return None


def facts(data):
    incident = data["incident"]
    iid = incident["id"]
    events = data["observed"]
    risk = data["risk"]
    findings, packet = [], []
    executions, _ = partition_events(events)
    for number, name in RULES.items():
        group = [e for e in executions if e["detection"] == name]
        if not group:
            continue
        technical, objective, first, second, benign, contain, fix = GUIDE[number]
        checks = [first, second]
        findings.append(dict(rule=name, count=len(group), technical=technical,
                             hypothesis=objective, checks=checks, false_positive=benign,
                             containment=contain, remediation=fix,
                             references=[ref(e, iid) for e in group[:25]]))
        packet.append(dict(id=number, behavior=technical, count=len(group), checks=checks,
                           span_seconds=group[-1]["ts"]-group[0]["ts"]))
    ips = Counter(safe_ip(e["src"]) for e in events if e["src"])
    assets = set()
    for e in events:
        if dst := safe_ip(e["dst"]):
            assets.add(dst)
        host = e["host"]
        if host and re.fullmatch(r"[a-zA-Z0-9.-]{1,64}", host) and not re.search(
                "secret|token|password|apikey|bearer|[a-zA-Z0-9]{24}", host, re.I):
            assets.add(host)
    confidence = "Limited"
    if findings and not data["truncated"]:
        confidence = "High" if risk["factors"]["confidence"]["points"] == 10 else "Moderate"
    trigger = incident["rule"] if incident["rule"] in ALERTS.values() else "Fired alert"
    result = dict(incident_id=iid, timestamp=incident["triggered"], origin=data["origin"],
                  scope="Latest 1000 observations" if data["truncated"] else "Available local evidence",
                  risk=risk, techniques=risk["techniques"], assets=sorted(assets)[:50],
                  indicators=[dict(source_ip=ip, observations=n,
                              reference=ref(next(e for e in events if safe_ip(e["src"]) == ip), iid))
                              for ip, n in ips.most_common(50) if ip],
                  confidence=dict(level=confidence, basis=f"{len(events)} local observations. "
                      "Confidence describes evidence completeness only. Intent is unverified."),
                  findings=findings, summary=f"Incident #{iid} | {trigger}. {risk['assessment']}",
                  recommendations=["Verify trigger timing and underlying evidence with the alert owner.",
                                   "Check the exercise schedule before considering any action."],
                  mode="deterministic", provider=None, reason="No eligible behavioral evidence")
    return result, packet


def prioritize(result, packet, selection):
    ids = [entry["id"] for entry in packet]
    if not isinstance(selection, dict) or set(selection) != {"order", "focus", "check"}:
        raise ValueError
    order, focus, check = (selection[k] for k in ("order", "focus", "check"))
    if (not isinstance(order, list) or len(order) != len(ids) or
            any(type(i) is not int for i in [*order, focus, check]) or
            sorted(order) != ids or focus not in ids or check not in (0, 1)):
        raise ValueError
    lookup = dict(zip(ids, result["findings"]))
    result["findings"] = [lookup[i] for i in order]
    lead = lookup[focus]
    result["summary"] = (f"Incident #{result['incident_id']} | {lead['rule']} "
                         f"({lead['count']} observations). {lead['technical']} "
                         + result["risk"]["assessment"])
    result["recommendations"] = list(dict.fromkeys(
        [lead["checks"][check]] + [c for i in order for c in lookup[i]["checks"]]))

