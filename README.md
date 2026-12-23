# CyberRange AI

CyberRange AI imports fired alerts, optionally detects patterns in bounded Splunk searches and builds local SQLite investigations and reports. It never modifies Splunk, executes containment actions or stores raw events.

## Run on Windows

Use the existing Python 3.15.1 virtual environment from the project root. Install dependencies once, then launch the local service.

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m backend.serve
```

Enter the search account password in the masked dialog. The process keeps authentication material in memory while running. Stop with Ctrl+C. Run one instance only. For one sync without a server use `python -m backend.serve --check` in the activated environment.

Open the [SOC dashboard](http://127.0.0.1:8765/) after startup. For a fresh checkout build the frontend first using the Phase 6 instructions. The API listens on 127.0.0.1:8765. It provides read-only access without local authentication. Use only on a trusted single-user machine. Do not forward this port or expose it to the LAN. Protect incidents.sqlite3 with local file permissions. It is Git-ignored, unencrypted and retained until manually removed.

| GET route | Response |
| --- | --- |
| [/health](http://127.0.0.1:8765/health) | Poll status, UTC last success, retrieved and inserted counts. Check status even on HTTP 200. |
| [/incidents](http://127.0.0.1:8765/incidents) | Newest first, limit 1–200 and offset 0–10000000 |
| /incidents/{id} | Local ID, rule, trigger time in Unix seconds and status |
| /rules | Local rule names |

The worker reads [Splunk fired alerts](https://help.splunk.com/en/splunk-enterprise/leverage-rest-apis/rest-api-reference/10.2/search-endpoints/search-endpoint-descriptions) at startup and 60 seconds after each poll completes. It imports all visible retained triggers across permitted namespaces. An incident starts open. Search ID, rule and trigger time form the duplicate key. Incomplete fetches are discarded. A later poll retries. Triggers that expire during downtime may be missed.

## Offline tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -v
.\.venv\Scripts\python.exe -m pip check
```

## Live check

For this lab run the following command from the workspace root.

```powershell
.\.venv\Scripts\python.exe -m backend.test_connection --lab
```

Enter the cyberrange_api password only in the masked CyberRange AI dialog. The masked prompt passes the password directly to the pinned client. Never paste credentials into shell commands or chat.

Lab mode connects only to 192.168.19.128 on 8089. The local Git-ignored splunk-lab.pem contains only the public leaf certificate. Python verifies the chain against that leaf, checks the name SplunkServerDefaultCert and compares the live SHA-256 fingerprint with the independently verified value in backend/lab_tls.py before sending credentials. No Windows trust changes are needed. If the certificate changes, stop and independently verify its replacement on the VM before updating the pin and public certificate. Never copy server.pem, which can contain private key material.

Without --lab, the client uses process variables listed in .env.example and standard HTTPS hostname validation. SPLUNK_CA_FILE optionally selects a trusted PEM bundle. No dotenv file is loaded.

The [Splunk export API](https://help.splunk.com/en/splunk-enterprise/rest-api-reference/10.6/search-endpoints/search-endpoint-descriptions) accepts POST searches. A lab export-specific HTTP 500 can trigger one read-only one-shot search. Password errors stop immediately. A missing index triggers a seven-day visibility check. Counts cover separate windows and should never be added together. Exit code 1 signals failure and 2 means some indexes remain unverified.

## Validation log

On 2026-12-22 the lab certificate matched the independently confirmed VM fingerprint and TLS 1.3 succeeded. After the account owner changed the password, the previous HTTP 500 cleared. Current context returned HTTP 200 for cyberrange_api with search capability. Both v2 export searches returned HTTP 200.

| Index | Last 15 minutes | Last 7 days |
| --- | ---: | ---: |
| main | 284 | 4,106,993 |
| linux | 71 | 12,126 |
| suricata | 801 | 42,390 |
| web_security | No row | 365 |

These are overlapping snapshots. The short window did not return a web_security row. The seven-day search verified access.

The live fired-alert sync returned zero visible triggers and created zero incidents. This does not verify visibility of each configured rule. Nonempty ingestion, recovery and duplicate prevention were tested with mocks. All 19 Phase 2 offline tests passed. A temporary Uvicorn server with a mock source returned HTTP 200 for health, incident listing and OpenAPI, then shut down. Dependency checks passed.

## Roadmap

- [x] Phase 1 — Verified TLS, identity, search capability and all four indexes
- [x] Phase 2 — FastAPI backend, SQLite incident storage and automated fired-alert polling
- [ ] Operational follow-up — Confirm ingestion of the next visible live trigger
- [x] Phase 3 — Event correlation, risk scoring and MITRE ATT&CK mapping
- [x] Phase 4 — Incident investigation and automated reports
- [x] Phase 5 — AI threat analysis and SOC Copilot with Ollama or Gemini
- [x] Phase 6 — Dark SOC dashboard with React and Tailwind CSS
- [x] Phase 7 — Telemetry, dashboard diagnostics, ATT&CK coverage and isolated demo
- [x] Operational follow-up — Verify a correlated live Windows sequence and its forwarding path

## Phase 3 operating guide

Use the activated virtual environment. Each command prompts locally for the password.

```powershell
python -m backend.visibility
python -m backend.serve --check --direct
python -m backend.serve --direct --window 300
```

Visibility reads the first 100 permitted saved searches and counts visible fired triggers. It never dispatches saved searches. In the lab the service account saw eight unrelated saved searches and zero fired triggers. The administrator originally created private objects. Ownership, sharing, tracking and retention should be checked by the owner in Search & Reporting and Activity > Triggered Alerts. No permissions were changed.

Direct mode is opt-in. The separate fired poll keeps its original cadence. Direct mode schedules one reviewed candidate export when eligible and at most once every five minutes per database, including failed attempts. A successful export is followed by a separate bounded telemetry count. The request uses a 15-minute lookback, max_time 20 seconds, head 300 and a local 2 MiB response limit. No retry or historical backfill. Check /health.direct separately. Matches count threshold groups in the latest sample, including repeats. Created counts new local incidents. At the cap, coverage may be incomplete. High-volume TCP or logon traffic can crowd out other sources. Missing field extractions, late arrivals and partial searches can also hide matches. Zero matches cannot establish absence.

The fixed SPL selects candidate records and derives fields. Python applies the following rules to unique event fingerprints in timestamp order. Each report has an ALERT counterpart with the same number and title.

| Report | Required behavior |
| --- | --- |
| SOC-001 - SSH Brute Force | Five sshd Failed password events per source IP over the rolling 15 minutes |
| SOC-002 - Network Reconnaissance | 20 distinct TCP destination ports per source and destination pair in five minutes |
| SOC-003 - Suspicious PowerShell | Sysmon process creation for PowerShell or pwsh with EncodedCommand, -enc or FromBase64String |
| SOC-004 - Windows Failed Login | Five 4625 events per host in five minutes |
| SOC-005 - Web Brute Force | Five Nginx POST /rest/user/login responses with HTTP 401 per source in five minutes. Repeated source matches share an incident for at least five minutes |
| SOC-006 - System Discovery | Three distinct Sysmon Event ID 1 executables per host in five minutes from systeminfo, hostname, whoami, ipconfig, net and tasklist |
| SOC-007 - Custom Suricata Alert | Signature ID 1000001, SOC LAB ICMP Echo Request. Lab validation only |

Five-minute spans exclude the upper endpoint. SOC-006 also parses native Sysmon XML. Other search branches use extracted Windows EventCode, Image and CommandLine, Suricata EVE fields, standard sshd and Nginx access text. Command lines, raw messages and passwords are excluded from SQLite. Normalized account names, addresses, hostnames, times and event fingerprints are sensitive. Restrict local file access.

GET /rules lists both names. GET /detections lists incident and rule pairs with direct or fired origin. GET /incidents/{id}/detail, /risk and /correlations extend the original API. Collection routes use limit and offset as above. No HTTP request launches a Splunk search. Additive SQLite migration creates evidence, indexes and a persistent scan cooldown on startup. Stop the service and back up the database before deployment.

Correlation considers up to 5000 recent observations in range. The window accepts 1 to 900 seconds and defaults to 300. Matching source, target or host can link groups. Account alone is insufficient. Login context needs two matching attributes. Stronger matches win, then nearer timestamps. Links are hypotheses, including when hosts or NAT addresses are shared. Login context alone creates no incident. Replay uses unique event fingerprints. Fired alerts retain separate identities because trigger metadata cannot prove the same underlying events.

Risk uses the latest 1000 observations. Add the largest severity weight (12 authentication failure, 15 discovery, 25 port scan, 30 repeated same-account guessing, 35 suspicious PowerShell), four per extra signal up to 20, five per distinct target identifier up to 15, ten per extra source type up to 20 and up to ten proportional to signals with actor and target. Low starts at 0, Medium 25, High 50 and Critical 75. Confidence measures field completeness. This is triage priority. Authorized lab work may score highly. Fired-only records have no behavioral score. ICMP validation has zero direct risk and no technique.

ATT&CK labels describe observed patterns. T1110.001 requires five failures with matching source, host and account within the rule window. T1046 requires port diversity. T1059.001 requires flagged PowerShell. Systeminfo, whoami, ipconfig and tasklist support T1082, T1033, T1016 and T1057 respectively. Net and hostname count toward discovery without assuming specific arguments.


## Phase 4 investigations and reports

Start with GET /detections. Use the returned incident_id for these local GET routes.

| Route | Purpose |
| --- | --- |
| /incidents/{id}/detail | Review the incident, observations, inferred relationships, risk breakdown and ATT&CK basis. Check truncated before interpreting the assessment. |
| /incidents/{id}/timeline?limit=50&offset=0 | Page through stored observations oldest first, ordered by Unix time then fingerprint. For a fired-only record the single entry is trigger metadata. |
| /incidents/{id}/report | Download a deterministic plain-text investigation report with UTC timestamps, observed evidence, inferred links, risk factors and analyst follow-up. |

Reports are generated automatically on request from the local detail snapshot. No report files are written by the server. Protect downloads like the database. The latest 1000 observations determine the report and score. Page through the timeline for older evidence. A link references event fingerprints and gives matching fields, signed time difference and the applied window. A positive difference means the related event occurred later. Shared identifiers do not establish causality. Verify authorization and exercise timing before escalation.

## Phase 3 and 4 validation, 2026-12-22

- Live visibility check found eight accessible saved searches, none of the seven report or alert pairs, and zero visible triggers.
- The initial reviewed export returned 295 candidate rows (262 suricata, 32 main, one linux). A later, separate full pipeline check returned 191 candidates, zero matching groups, zero visible fired alerts and zero new incidents. The samples overlap. No attack traffic was generated. No positive live detection, web sample or populated live investigation was verified.
- Offline tests use synthetic observations, mocked transport and temporary databases. They cover threshold boundaries, duplicate suppression, migration, risk and technique attribution, correlation, pagination, report contents and sensitive-field exclusion. The tests do not validate Splunk field extraction against every live source.


## Phase 5 | SOC Copilot and incident analysis

Default mode is deterministic, with no model or outbound AI traffic. Set process variables before starting backend.serve and restart after a change. Never commit keys, put them in browser code or paste them into commands. No dotenv loader is used. The existing Python 3.15.1 environment and HTTPX support both providers without new Python packages.

### Phase 8.1 ? Local Qwen prioritization

The provider remains off by default. Setting SOC_PROVIDER to ollama selects qwen3:4b when SOC_MODEL is unset. Requests go to http://127.0.0.1:11434/api/chat with streaming disabled. For qwen3:4b the adapter disables thinking to keep the structured selection within the output budget. Incomplete responses and invalid selections fall back to local deterministic analysis. A failed selection is cached for 30 seconds.

For [local Ollama](https://docs.ollama.com/api/chat), install a local model supporting structured JSON. Start Ollama on its default loopback interface with cloud features disabled (OLLAMA_NO_CLOUD=1 on the Ollama server). Use the installed local tag. Before launching the dashboard, optionally run `.\.venv\Scripts\python.exe -m backend.check_ollama` to warm qwen3:4b and validate a synthetic selection. This explicit check allows 60 seconds for model loading and inference. It uses no database, Splunk connection or external provider. The backend trusts the local daemon to run locally.

```powershell
$env:SOC_PROVIDER = 'ollama'
$env:SOC_MODEL = 'qwen3:4b'
.\.venv\Scripts\python.exe -m backend.serve --direct
```

For [Gemini structured output](https://ai.google.dev/gemini-api/docs/structured-output), choose a supported generateContent model in your account. Enable external processing only with authorization. Inject GEMINI_API_KEY using a secret manager or the masked PowerShell prompt below. The key exists in plaintext in the process environment while running. Use a trusted single-user machine.

```powershell
$env:SOC_PROVIDER = 'gemini'
$env:SOC_MODEL = Read-Host 'Gemini model ID'
$env:SOC_ALLOW_EXTERNAL = '1'
$env:GEMINI_API_KEY = [System.Net.NetworkCredential]::new('', (Read-Host 'Gemini API key' -AsSecureString)).Password
try { .\.venv\Scripts\python.exe -m backend.serve --direct }
finally { Remove-Item Env:GEMINI_API_KEY, Env:SOC_ALLOW_EXTERNAL -ErrorAction SilentlyContinue }
```

Set SOC_PROVIDER to none to disable model use. GET /ai/status reports configuration and the last attempted call without probing providers. POST /incidents/{id}/analysis, /summary and /recommendations take no body. POST /copilot accepts a question and optional incident_id. Use a returned ID for follow-ups. The server keeps no conversation history.

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8765/copilot -ContentType application/json -Body '{"question":"What suspicious activity occurred today?"}'
```

Copilot recognizes bounded English intents for UTC today (50 incidents), repeated failures (latest 1000 observations, up to 50 sources), PowerShell, related events (50), risk factors, next steps and summaries. It never executes text. Questions and logs stay local. Provider input consists of fixed behavior descriptions, rule numbers, counts, elapsed seconds and check options. No incident identifiers, raw events, hostnames, usernames, IPs, timestamps or question text are sent. Even aggregates may be sensitive. External processing can incur fees.

AI prioritization selects a lead finding, ranks eligible behaviors and chooses the first check. The backend rejects unknown selections and renders reviewed text locally. The model cannot supply factual prose, change scores, invent indicators or invoke tools. Only ai-prioritized responses used a validated model choice. Deterministic mode covers disabled, busy, failed, malformed, validation-only and metadata-only cases. Indicators describe observations. Hypotheses and conditional remediation require human review. Fired-only incidents lack behavioral evidence. Event IDs are stored fingerprints, not native Windows record numbers. Findings cite up to 25 events each. Assets and source indicators are capped at 50. Use the timeline to review additional evidence.

The single-process limit is 30 investigation POSTs per minute with one model call at a time. Requests use a 12-second provider deadline and 64 KiB response limit. Up to 64 sanitized selection results are reused for five minutes (30 seconds for failures). Local evidence is read again on every request. Offline provider tests use synthetic fixtures and mocked HTTP, with no live model calls.


## Phase 6 | React and Tailwind SOC dashboard

Build from the workspace root with Node.js 24 and npm. The lockfile pins the frontend dependency tree. FastAPI mounts the built application at startup when frontend/dist exists. No second server, CDN, CORS exception or browser API key is needed.

```powershell
npm.cmd --prefix frontend ci --ignore-scripts --no-audit --no-fund
npm.cmd --prefix frontend run build
.\.venv\Scripts\python.exe -m backend.serve --direct
```

Open [Security overview](http://127.0.0.1:8765/). Omit --direct for fired alerts only. The Overview, Incidents, Detection rules and SOC Copilot views use the existing localhost API. The catalog describes reviewed rules and cannot verify their live visibility. No sample data is inserted on startup.

- GET /dashboard?hours=24 accepts 24, 168 and 720 hours. The queue and charts summarize the latest 100 matching incidents by latest activity. Historical records outside this snapshot remain available through /incidents. Charts count incidents by latest activity, not individual events. Risk uses the same 1000-event incident limit as detail.
- Automatic refresh every minute reads local status and snapshots. Manual Refresh also reloads the open detail. Splunk connected reflects the latest successful fired poll. Check direct collection status separately. Refresh never dispatches a Splunk search or model call.
- Select an incident to inspect risk, evidence, links and the report. Analyze incident explicitly requests provider-assisted or deterministic analysis. Ask Copilot carries the incident ID into the conversation. The last 20 exchanges are kept in browser memory while the view stays open. Review the provider mode before requesting analysis. Never enter secrets in chat.
- Run the optional browser smoke test after building with Chrome installed. It uses temporary synthetic evidence, a loopback server, mocked Splunk and disabled AI. It checks desktop and mobile views, empty data, navigation, incident analysis and Copilot.

```powershell
.\.venv\Scripts\python.exe -m unittest discover -v
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m tests.browser_smoke
```

### Phase 5 and 6 validation scope

The provider adapters were tested with mocked HTTP. A separate synthetic API check with local qwen3:4b verified validated prioritization and cache reuse. The first request fell back to deterministic analysis. Gemini remains mock-tested only. Browser and API tests use isolated databases. No live Splunk searches or changes to live evidence are required for these phases. Remaining operational checks include validating a real positive incident and, if enabled, the chosen model deployment.


## Phase 7 | Telemetry and live integration

Run one live collector from the project root. Restart after rebuilding. The browser refreshes local state every minute. Refresh does not contact Splunk.

```powershell
.\.venv\Scripts\python.exe -m backend.serve --direct
```

Open [live operations](http://127.0.0.1:8765/). The 24-hour, 7-day and 30-day filters apply to incidents. The telemetry strip always uses an independent 15-minute window. It sums visible records indexed in that interval across main, linux, suricata and web_security with event time limited to the past hour. The ingestion rate is this sum divided by 900 seconds. Late or future-dated records outside that bound are excluded. Missing index rows display a dash. These are recent counts, not lifetime storage totals. Overlapping samples cannot be added together.

**Infrastructure** shows the four expected log sources, index activity, candidate counts and the logical path to the pinned Splunk management endpoint and loopback backend. It does not infer physical links or undisclosed VM addresses. A successful fired poll verifies API access at that time only. An active index does not verify a daemon, a specific Sysmon channel or a forwarder. Counts older than 11 minutes are marked stale. In particular, main can carry unrelated events. A quiet Nginx index does not prove failure.

GET /health exposes the current process mode, fired poll status, direct search timing, sample and unique counts, retained candidates, matches, inserts, cap flag, error and telemetry. Last successful results survive transient errors within the process. A failed direct search skips the secondary count. The next search time is an estimate. On restart the SQLite cooldown still applies, but in-memory diagnostics and overlap history reset. Each count uses the reviewed INGESTION search with a 20-second requested limit, no automatic retry and the same verified TLS client. Omit --direct to disable both searches.

The candidate export remains capped at 300 rows for 15 minutes. Normalized candidates from overlapping polls are retained in memory within the event window, deduplicated by fingerprint and reconsidered together. Matches can therefore repeat while new observations remain zero. This can recover a threshold split across samples. It cannot recover records omitted from every export. The head limit has no safe continuation cursor. There is no automatic backfill. Inspect per-index candidates and truncation before drawing conclusions. Fired retrieval uses pages of 100, rejects changing totals, responses over 2 MiB and totals over 10000 per listing, and retries incomplete polls on the next cycle.

**MITRE ATT&CK** separates implemented mappings from techniques supported by evidence in the selected dashboard incident snapshot. The counts are incidents per technique, not total ATT&CK framework coverage. **AI settings** shows the configured provider, last attempted model result, fallback and external-processing state. It never probes a provider, accepts secrets or changes deployment settings.

### Isolated demo

```powershell
.\.venv\Scripts\python.exe -m backend.serve --demo
```

Open [synthetic demo](http://127.0.0.1:8766/). This process uses a temporary SQLite database, reserved example addresses, deterministic Copilot and a fixed synthetic sample. It never reads the live incident database or contacts Splunk or an AI provider. The banner, response header and downloaded reports identify synthetic evidence. Exit with Ctrl+C. Restart to reseed. Demo cannot be combined with --direct or --check.

### Explicit controlled validation

Stop other live collectors first. Run only on the authorized lab workstation. Choose one check per cooldown. These commands are separate from offline tests. They prompt for the restricted account and manual operator activity. After confirmation they wait 120 seconds, then use the approved searches and local API. They persist only actual observed matches.

```powershell
.\.venv\Scripts\python.exe -m backend.validate_live --windows
.\.venv\Scripts\python.exe -m backend.validate_live --icmp
```

The Windows check asks the operator to run hostname, whoami and systeminfo once. It needs Sysmon process creation forwarding and matching extracted fields. The ICMP check asks the operator to send one echo from Kali to the configured lab VM. Signature 1000001 remains a validation event without ATT&CK attribution. Time proximity cannot prove causality. The checks inspect dashboard, evidence, risk, report and deterministic Copilot results only when a corresponding observation exists.

### Phase 7 validation log | 2026-12-22

| Live check | Visible indexed total | Events/s | main | linux | suricata | web_security | Export candidates | Matches |
| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: |
| Local Windows sequence | 8709 | 9.677 | 8325 | 14 | 370 | No row | 37 | 0 |
| Single echo to lab VM | 8482 | 9.424 | 8147 | 11 | 324 | No row | 38 | 0 |

Both checks saw zero fired triggers and created zero incidents. Neither export hit its cap. The Windows commands completed, but no matching process sequence was seen. Local checks did not find a registered Sysmon or Splunk service. The echo command exited successfully, but no matching signature was seen. Verify the actual Windows event source, process creation forwarding and field extraction, and whether the Suricata sensor sees that network path. No changes were made to sensors or Splunk.

The downstream positive path was validated separately with isolated fixtures. It covered detection, successful-login correlation, incident creation, risk, ATT&CK attribution, dashboard, timeline, investigation, report and deterministic Copilot. At that stage a positive live chain was unverified. See the later SOC-006 production verification. No synthetic record was inserted in the live database.

## Phase 7 | SOC-006 troubleshooting, 2026-12-22

Manual infrastructure checks supersede the earlier uncertain Windows service status. The operator verified Sysmon64 and SplunkForwarder running on Windows 192.168.19.129, recent Event ID 1 records and connectivity to uc01 (192.168.19.128) on TCP 9997. The operator also verified Suricata on Ubuntu ens37. The custom ICMP rule is scoped to Kali 192.168.19.130 toward Ubuntu 192.168.19.128. An echo from Windows does not validate this path.

The approved read-only diagnostic is separate from the production collector. Use it only for an explicit manual check after allowing time for forwarding.

```powershell
.\.venv\Scripts\python.exe -m backend.sysmon_profile
```

The profile limits index time to the last 30 minutes and event time to seven hours either side of the search clock. It samples up to 3000 matching records, returns up to 100 aggregate groups and requests a 20-second search limit. It does not store results, export raw messages or create incidents. Counts are sample counts. The text marker can also match other log sources mentioning Sysmon. Check sourcetype, format, event ID and candidate together. Old extraction counts require EventCode=1 plus a nonempty Image basename. New extraction counts indicate nonempty profile images, not rule hits.

After the operator ran hostname.exe, whoami.exe and systeminfo.exe manually, the grouped profile showed one of each on the same Windows host in XmlWinEventLog:Microsoft-Windows-Sysmon/Operational. The indexed event timestamps spanned 116 ms. Embedded UTC timestamps were within 20 ms of event time. The Splunk search clock was within one second of the local request and indexing lag was approximately 64 seconds. The earlier 45-second live validation delay may be too short. Wait for forwarding before evaluating coverage.


The original search required an extracted EventCode and Image before processing the raw XML. Neither field was available for the test events. The grouped profile verified the diagnosis without creating incidents.

### SOC-006 production correction and verification

The authorized SYSMON_EVIDENCE export now includes the verified XmlWinEventLog:Microsoft-Windows-Sysmon/Operational sourcetype in the initial search. For XML discovery it reads the actual EventID, EventRecordID, Computer, Image and UtcTime. It matches Image exactly so that ParentImage and command-line references cannot substitute for a process. Only Event ID 1 with one of the six existing executable basenames qualifies. Previously extracted discovery fields still work for non-XML sources. The other rule branches, the 15-minute lookback, 300-row cap and the original indexed-event fingerprint are retained.

Local correlation groups three distinct discovery executable names on one host in a sliding five-minute span using Splunk event time. The timeline also shows the original Sysmon UTC time and native record number. A match within one detection group does not require a separate inferred link between incidents. The original replay key remains the fingerprint of index, event location and raw event. Multiple indexed copies of one native Windows event can have different fingerprints. The timeline and report call out this condition. Earlier versions counted indexed observations in frequency scoring.

For a scheduled live check start the collector with --direct. Wait until it is ready, then have the operator run the three local commands once on the monitored Windows host. Allow at least two minutes for forwarding and wait for the next successful scheduled search after ingestion. Avoid starting a second collector or forcing an early search. A full export can omit candidates. Review /health and the incident timeline.

Only after operator confirmation, backend.lab_review.mark_discovery can associate exact stored record IDs, host, executable names and UTC timestamps with the exercise. This adds local annotations without editing observations, scores or Splunk. The full incident is labeled authorized only while all its observations are so attributed and the snapshot is complete. Never classify all SOC-006 detections as lab activity.

On 2026-12-22 the first corrected production poll recovered the earlier manually executed sequence from individual indexed records. It created direct incident #1. Headless Chrome verified the dashboard row, Medium score of 40, T1082 and T1033, timeline and incident-1.txt download. Six distinct indexed fingerprints represented three native records. No aggregated diagnostic results were ingested.

The subsequent poll added three further indexed copies of those same native records to #1, without creating another incident. Its final nine fingerprints represent three distinct Sysmon records. The first two exports hit the 300-candidate cap. They cannot establish coverage of all activity. Further indexed copies can retain an existing validation label only within the same incident and with identical host, command, record ID and native UTC.

**Fresh live trace, incident #2.** The operator reported 17:42:08.480 UTC. The matching Windows XML records were hostname.exe (10286), whoami.exe (10287) and systeminfo.exe (10288), spanning 17:41:58.225 to 17:41:58.324 UTC on the same host. This is about ten seconds earlier than the supplied timestamp. Attribution relies on the operator-confirmed exercise, host and sequence rather than exact clock equality. The scheduled export at 17:45:45 UTC returned 249 candidates, including 13 from main, and created one new direct incident with three unique observations. It did not reach the cap.

The verified assessment was Authorized lab validation, with no confirmed compromise. The Medium score of 28 comprised severity 15, frequency 8, assets 5, corroboration 0 and confidence 0. Host and image evidence did not establish an actor. T1082 maps to systeminfo and T1033 to whoami. Hostname counts toward the three-command rule without adding a technique. Chrome verified the live dashboard, timeline, score, both techniques and the downloaded incident-2.txt containing the three fingerprints and record IDs. Local Copilot returned the same score factors. No Splunk settings, permissions, thresholds, fingerprint formula or score weights changed.

**Repeatable checks.** All 73 offline tests passed, including the prior 67. The production frontend build, dependency check and both isolated browser smoke tests passed. With a live backend running, node frontend/verify-discovery.mjs 2 checks the reviewed exercise on localhost. It expects this specific three-command validation scenario and downloads its report temporarily. Keep local report exports private because they contain normalized evidence identifiers.

### Phase 8.2 ? Native Sysmon detection

Within a correlation batch, SOC-006 uses one execution per normalized host, Sysmon Event ID 1 record number, UTC timestamp and command basename. The earliest Splunk event time wins, with the fingerprint breaking ties. Incomplete identities retain fingerprint matching. Three distinct commands must still occur on the same host less than 300 seconds apart. Replayed copies cannot extend the detection window or advance the trigger time within that batch.

The timeline and report retain indexed fingerprints. Risk uses one representative per complete native identity. Copilot finding counts and model inputs use distinct executions within the available evidence. Live validation applies the start time after deduplication. The later approved index-time addition leaves detection predicates unchanged.

An additive SQLite index matches complete native identities against stored SOC-006 evidence across polls and collector restarts. A new fingerprint of an existing execution stays visible in its original incident, even if it arrives alone. Replay-only groups produce zero new matches. Mixed groups are checked again with the stored event times. Existing incidents are retained. The lookup covers persisted evidence only, so unmatched candidates still depend on the rolling cache.


#### Score interpretation

Risk is calculated on read. Phase 8.2 applies the existing weights, caps and severity boundaries to unique executions. Missing native fields retain fingerprint-based scoring. When copies exist, the detail page and report compare both scores on the same evidence snapshot. The risk API includes the earlier method under indexed_comparison. This reconstruction cannot recover a past snapshot after new evidence arrived. Earlier validation results above remain as observed. No stored incident or historical report is rewritten.

#### Collection diagnostics

Collection details show raw candidate rows, unique fingerprints and the subset with complete Sysmon identities. Duplicate Sysmon rows equal native rows minus distinct identities in the current export, excluding cached observations. Incident details count the displayed evidence snapshot instead. The 300-row warning indicates possible truncation. The last successful direct collection is separate from fired and ingestion polls.

The approved export adds indexed_epoch from Splunk _indextime. Collection details show median and maximum seconds from event time to index time across the latest exported candidates, with a sample count. Missing timestamps give no measurement. Negative differences are counted separately because clock skew and timestamp precision can affect them. Index times are discarded after aggregation. This measures ingestion, excluding the subsequent wait for a poll.

#### Phase 8.2 verification on 2026-12-23

All seven rules have offline coverage. The live review used two bounded direct exports, sequential ingestion counts and a separate grouped Sysmon diagnostic. The grouped sample reached its 3,000-event bound. It cannot establish full coverage. Production evidence was backed up and integrity checked. Validation writes used temporary SQLite only.

| Rule | Live evidence in this review | Extraction or reliability limit |
| --- | --- | --- |
| SOC-001 | Linux ingestion only | Requires standard sshd failure text and a parseable peer. Alternate formats may be missed. |
| SOC-002 | TCP candidates extracted, no qualifying group | Requires EVE protocol, both addresses and valid ports. Volume can consume the shared cap. |
| SOC-003 | No qualifying observation | Depends on extracted EventCode, Image and CommandLine. The discovery XML adapter does not supply these for PowerShell. |
| SOC-004 | Successful Windows logins only | Requires extracted 4625 and a usable host. A forwarding host fallback can merge endpoint identities. |
| SOC-005 | No web candidates | Requires the expected client-first access format, exact login path, POST and 401. Proxy or format changes can affect grouping. |
| SOC-006 | Positive live detection | Six fingerprints represented three complete native executions. Missing record ID or UTC prevents native matching. |
| SOC-007 | Suricata traffic only | Depends on the extracted signature ID. Signature 1000001 is validation only. |

The follow-up export contained 115 rows below the cap. Its six native Sysmon rows produced one Medium 28 detection. Median Sysmon ingestion delay was 148.43 seconds and maximum was 249.10 seconds. Across all candidates 71 nonnegative measurements had a median of 1.37 seconds and maximum of 577.31 seconds. The other 44 were negative. Check timestamp precision and clock alignment before generalizing. Missing matches do not prove a detector failed or that activity was absent.

Replaying each of two existing genuine incidents in isolated storage produced one incident for three native records. Six additional indexed copies per incident remained visible. Repeating the export inserted nothing. The same nine observations scored 40 by the indexed method and 28 by the native method.

Local qwen3:4b validation used a genuine SOC-006 snapshot. The initial request fell back after 10.060 seconds. A warm request validated in 2.256 seconds including local HTTP overhead. Three local citations matched the snapshot and both recommendations matched approved checks. Copilot reused the validated choice for summary and next steps. Risk explanation remained deterministic. These timings are individual observations.

### Phase 8.3 | Local security

Run the supplied loopback launcher only. The API rejects cross-origin browser requests, nonlocal peers and unexpected hosts. Interactive API documentation is disabled. The process accepts 600 requests per minute, with a separate 30-per-minute investigation limit. Only Copilot and local review POST requests take a body (JSON, 8 KiB maximum). The launcher limits concurrent connections and disables access logs. Other processes on the same machine remain in the trust boundary.

The model adapter reconstructs the outbound packet from approved guide entries and bounded integers. Strict local validation rejects duplicate JSON keys, fabricated citations, new recommendations and invalid finding selections. Providers cannot change risk, ATT&CK, references or response text.

Ollama gets a 30-second HTTP timeout with a 33-second outer deadline for cold loads. Dashboard investigation requests allow 36 seconds. One inference runs per application at a time. A busy model returns deterministic results immediately. There are no automatic retries. An unsuccessful packet waits 30 seconds before another attempt. The local request specifies a 4096-token context and a 512-token output budget. The daemon controls actual hardware allocation.

The masked lab login passes the password directly to the pinned client. It does not populate process environment variables. The reusable Basic authorization value remains sensitive in memory. The Splunk transport checks the complete reviewed request, including the window and output mode, before connecting.

Health responses expose only reviewed failure categories or HTTP status codes. Unexpected exception messages are suppressed.

Save reports and backup copies outside the checkout. Git excludes generated incident text downloads, backup directories and common backup suffixes. Renaming sensitive artifacts can bypass filename rules.

In Infrastructure, expand Timing sample for each index with candidates. A negative difference smaller than one second can reflect timestamp precision. Larger negative offsets need clock and extraction checks. Counts are diagnostic observations only and never change detection thresholds or scoring.

Read the [security policy](SECURITY.md), [threat model](docs/threat-model.md) and [Phase 8.3 review](docs/security-hardening.md) for deployment precautions, timing checks and the detection backlog.

### Phase 8.4 | Analyst workspace

The first launch adds analyst_reviews and its index. Back up SQLite before upgrading. Existing open cases display as New. Status and timestamped analyst notes are local. Notes are excluded from reports, model requests and evidence. Reports include case status. The latest 50 reviews appear in the workspace. Review writes require a matching browser origin, a dashboard header, a current revision and a bounded JSON body. This is still a single-operator application. Save drafts before navigating or refreshing.

AI settings provides an explicit local model check when Ollama is configured. It queries only the fixed loopback tags endpoint with no evidence. The last timestamped result distinguishes installation from successful inference. Copilot shows end-to-end response time separately from provider request time. Cached selections carry no new inference duration.

Detection rules lists the seven reviewed thresholds, source requirements, base severity points and potential technique mappings. At the Phase 8.4 baseline only SOC-006 had positive live verification. See Phase 8.5 below for subsequent results. Partial means source evidence only. Live validation history is independent of the selected time range. ATT&CK links use direct evidence within the current incident snapshot.

Infrastructure separates the last successful API call from inferred index activity. Source services remain unverified. Up to 24 successful rolling ingestion totals are kept in memory for the current process, with gaps visible in the poll timestamps. The overlapping windows must not be summed. No queries run on dashboard refresh. Demo has no live history.

The overview uses the latest 100 incidents in the selected range. Activity bins use each incident’s latest event, not log volume. Use the arrow keys on the chart to inspect bins. Rule counts require direct evidence. SOC_SCREENSHOT=1 during browser smoke saves only isolated demo screenshots under frontend/screenshots/.

### Phase 8.5 | Operational validation

The reviewed Sysmon XML export now checks Event ID 1, the exact Image basename and the exact CommandLine field for SOC-003. It discards the temporary command field before export. Only the existing process name, flag and allowlisted fields reach the collector. Parent fields cannot satisfy the rule. Other source handling, the 15-minute window, 300-row cap, fingerprints and detection thresholds are unchanged. Restart the collector to load a newly reviewed query.

The incident filter includes both boundaries of the rolling interval in UTC epoch seconds. A quiet 24-hour view can coexist with older persisted evidence and active 15-minute ingestion. Select Last 7 days or Last 30 days to review older cases. The database resolves from the project root regardless of the launcher working directory. Analyst reviews leave the incident activity timestamp unchanged.

#### Detection verification

The December 23 lab run observed SOC-007 for the expected Kali-to-Ubuntu echo and SOC-003 after the benign PowerShell marker exercise. The matching SOC-003 observation confirms detection on the updated query. The export does not retain the raw command or a branch identifier, so the individual match cannot independently prove which extraction branch supplied it. SOC-006 retains its prior positive verification. SOC-001, SOC-002, SOC-004 and SOC-005 have related telemetry and offline coverage only. The operator confirmed Nginx and a proxied Juice Shop page, and ingestion returned web_security rows. These do not establish the five qualifying login failures.

Validation labels describe historical checks rather than current service health. Restart running servers to load catalog changes. The test suite uses synthetic temporary evidence only.

See the [Phase 8.5 operational record](docs/phase-8-5.md) for the live and historical checks, limitations and restart procedure.

### Phase 9 | Native PowerShell identity

The approved export adds only the xml_ps discriminator. For future matching XML records, the existing native execution pipeline uses host, Event ID 1, record number, UTC and executable basename. The two PowerShell basenames remain distinct. Incomplete identities remain fingerprint-based. Existing observations are never backfilled from timestamp proximity. Back up SQLite before startup adds the lookup index.

Copy lab.example.toml to ignored lab.local.toml before live use. Configure the pinned lab address, certificate name, independently verified SHA-256 digest, search account and approved validation source. Keep passwords out of this file.
