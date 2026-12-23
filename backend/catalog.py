"""Reviewed rule metadata. Validation history is independent of current incidents."""
from .intelligence import RULES, ALERTS, TECHNIQUES, SEVERITY
from .analysis import GUIDE


# Source, threshold, live review, caveat, base signal and potential mappings.
REVIEW = {
    1: ("Linux sshd", "5 password failures per source IP in 15 min", "Partial",
        "Requires standard sshd text. Guessing needs a matching actor, host and source.",
        "failure", ("guessing",)),
    2: ("Suricata EVE", "20 distinct TCP ports per source and target in 5 min", "Partial",
        "TCP observations alone do not establish a scan. The export cap may hide ports.",
        "service_scan", ("service_scan",)),
    3: ("Windows Sysmon", "1 PowerShell or pwsh process with an encoding or Base64 marker",
        "Live verified", "XML requires Event ID 1 and exact Image and CommandLine fields. Encoding markers alone do not establish intent.",
        "powershell", ("powershell",)),
    4: ("Windows Security", "5 failed logins (4625) per host in 5 min", "Partial",
        "Forwarder fallback can merge hosts. Guessing requires stronger actor evidence.",
        "failure", ("guessing",)),
    5: ("Nginx / Juice Shop", "5 POST /rest/user/login responses with 401 per IP in 5 min",
        "Partial", "Proxy addresses and access log formats affect grouping.",
        "web_failure", ()),
    6: ("Windows Sysmon", "3 distinct approved process names per host in 5 min", "Live verified",
        "Incomplete native IDs use fingerprints. Mapping depends on the executable.",
        "hostname", ("systeminfo", "whoami", "ipconfig", "tasklist")),
    7: ("Suricata EVE", "1 match for signature 1000001", "Live verified",
        "Lab validation only. A sensor event alone does not verify this signature.",
        "validation", ()),
}


def catalog():
    return [dict(report=RULES[i], alert=ALERTS[i], description=GUIDE[i][0],
                 source=source, threshold=threshold, live=live, limitation=limit,
                 offline="Offline tested", severity=SEVERITY[kind],
                 techniques=[TECHNIQUES[key][0] for key in mappings])
            for i, (source, threshold, live, limit, kind, mappings) in REVIEW.items()]
