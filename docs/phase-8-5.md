# Phase 8.5 operational record

December 23, 2026. Times below are UTC. Results are point-in-time observations from this lab. They are not classifier defaults, fixtures or service-level guarantees.

## Startup and scope

Use a single collector on 127.0.0.1 port 8765. Stop the previous launcher gracefully before starting another. The database is incidents.sqlite3 at the repository root. Verify its backup, integrity and foreign keys before any schema change. This phase needed no migration. The analyst history table added in Phase 8.4 was present.

~~~powershell
$env:SOC_PROVIDER = 'ollama'
$env:SOC_MODEL = 'qwen3:4b'
$env:SOC_ALLOW_EXTERNAL = '0'
.\.venv\Scripts\python.exe -m backend.serve --direct
~~~

Enter the search account password only in the masked dialog. Check the configured provider and actual inference separately. The synthetic demo on port 8766 uses temporary storage and disables provider and Splunk access. Never copy demo rows into live storage.

## Findings

- The initial 24-hour cutoff at 18:04:40 on December 22 excluded the two December 22 SOC-006 records at 17:30:37 and 17:41:58. Both were present in the seven-day and 30-day views with nine indexed observations and a native score of 28 each. The ingestion strip covers a separate rolling 15 minutes.
- A controlled ICMP echo yielded a SOC-007 validation incident at 18:06:30 on December 23. The source and destination matched the approved lab route. The analyst review marked it Resolved. Score zero and no technique attribution are intentional.
- A harmless printed marker exercise was followed by a SOC-003 detection at 18:10:39. The updated collector first showed one PowerShell observation and Medium 40. A later poll showed three fingerprints at the same event second and Medium 48. The collector created no second incident. These fingerprints do not establish a count of unique processes. The stored PowerShell observations lack a complete native identity. The analyst review remains Investigating. Preserve the evidence and require independent native identity verification before considering any reconciliation.
- Chrome verified local review persistence, evidence timelines and report downloads. Report text included the expected fingerprints and status and omitted analyst notes. The pre-existing evidence, lab attribution and incident identity fields matched the verified backup.
- Local qwen3:4b selected approved checks on historical SOC-006 in 11.733 seconds and fresh SOC-003 in 3.181 seconds. After more observations arrived, a new validated selection took 2.854 seconds with three verified references. Copilot reused cached recommendations. Risk explanations remained deterministic. No external model was enabled.
- Operator checks confirmed Nginx and a proxied Juice Shop page. A later ingestion count contained 41 web_security rows. The 18:16:53 export contained no qualifying web login candidates. No positive SOC-005 sequence was verified.
- SOC-001 had zero reported SSH failures during the manual check. SOC-004 had no reported matching 4625 events. Suricata TCP candidates were present but no qualifying SOC-002 group was seen. The operator had no independent flow summary. The application did not generate credential attempts or network scans.

## Timing and residual uncertainty

The 18:16:53 export returned 251 candidates. The next export at 18:21:54 returned 281. Neither reached the 300-row limit. Across the six main candidates in the latter export median ingestion latency was 407.52 seconds and maximum was 622.02 seconds. Main can include records from several Windows channels. These are not per-process forwarding measurements.

The approved grouped Sysmon profile reached its 3000-event cap. All 2967 XML process records had an image extracted by the adapter. Zero had the previous EventCode and Image pair. The coarse server-to-workstation time interval was approximately -1.354 to +0.212 seconds. No single-record process group supplied a paired timestamp. The operator reported running Windows services and synchronized Windows and Ubuntu clocks. This evidence favors further review of forwarding, buffering and repeated indexing, without isolating a cause.

Keep checks read-only. Compare embedded UTC with event time on the same record and the first index time with subsequent copies. Review existing forwarder queue history, indexer load and VM suspension history. Never subtract unrelated group maxima or infer a service outage from an empty index. Preserve the five-minute direct cadence, 15-minute window and existing thresholds. Obtain approval before further production SPL changes.
