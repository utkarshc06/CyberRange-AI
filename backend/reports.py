"""Local, deterministic analyst reports. No network calls or external models."""
from collections import Counter
from datetime import datetime, timezone


def utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat()


def report(data):
    incident = data["incident"]
    events = data["observed"]
    risk = data["risk"]
    rules = Counter(e["detection"] for e in events if e["detection"])
    questions = []
    if not events:
        questions.append("Verify the trigger and review its underlying results with the alert owner.")
    if any(e["kind"] in ("failure", "web_failure") for e in events):
        questions.append("Check whether successful sign-ins involved the same account and source.")
    if any(e["kind"] == "service_scan" for e in events):
        questions.append("Compare the observed port activity with approved network inventory work.")
    if any(e["source"] == "main" and e["kind"] not in ("failure","login") for e in events):
        questions.append("Verify process ancestry and the authorized exercise schedule on the host.")
    if risk["assessment"] == "Lab validation":
        questions.append("Confirm the ICMP test against the lab schedule.")
    lines = [
        f"CyberRange AI | Incident {incident['id']} | {incident['status']}",
        f"Origin  {data['origin']} | {incident['rule']}",
        f"Incident timestamp  {utc(incident['triggered'])}",
        risk["assessment"],
        "Scope  Latest 1000 observations only" if data["truncated"] else
        "Scope  Available local evidence only. Search coverage may be incomplete.",
        "", "Risk assessment",
        f"{risk['level']} ({risk['score']}/100)" if risk["score"] is not None else "Unscored",
    ]
    if data.get("indexed_copies"):
        lines.append(data["indexed_copies"])
    for name, factor in risk["factors"].items():
        lines.append(f"{name} +{factor['points']}  {factor['reason']}")
    lines.extend(["", "ATT&CK behavior mappings"])
    lines.extend(f"{t['id']} {t['name']} ({t['basis']})" for t in risk["techniques"])
    if not risk["techniques"]:
        lines.append("No supported technique")
    lines.extend(["", "Observed evidence"])
    for rule, count in rules.items():
        lines.append(f"{rule} | {count} observations")
    if not events:
        lines.append("Only fired alert metadata is available.")
    for e in events:
        values = " ".join(f"{k}={e[k]}" for k in ("src","dst","port","host","user") if e[k])
        if e.get("sysmon_event_id"):
            values += f" Sysmon ID 1 | record {e.get('record_id', 'unavailable')} | {e.get('sysmon_utc', '')}"
        if e.get("authorized_lab"):
            values += " | Authorized lab validation"
        lines.append(f"{utc(e['ts'])} {e['source']} {e['kind']} {values} [{e['key']}]")
    lines.extend(["", "Inferred relationships (causality unverified)"])
    for link in data["inferred_links"]:
        lines.append(f"{link['anchor']} -> {link['related']} | shared {', '.join(link['shared'])}"
                     f" | delta {link['seconds']:+d}s within {link['window']}s")
    if not data["inferred_links"]:
        lines.append("No additional links recorded")
    lines.extend(["", "Analyst follow-up", *questions])
    return "\n".join(lines)+"\n"



