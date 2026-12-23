# Phase 8.3 security and reliability review

Review date 2026-12-23. Baseline f585ac8. This is a defensive source review and local regression record. Severity reflects impact in the single-operator lab. No independent penetration test or production assurance is implied.

## Findings and disposition

| Priority | Finding | Disposition |
| --- | --- | --- |
| Medium | Only investigation routes checked browser origins. The application lacked a streaming body cap. | Enforced loopback peer, exact Host and origin policy, Fetch Metadata checks, size and time limits across the app. No CORS grants. |
| Medium | Unreviewed alert names, validation inputs and upstream errors could reach API clients. | Public alert labels use the catalog. Rejected inputs and health errors use fixed text or status codes. Access logging is off in the launcher. |
| Medium | The masked login temporarily placed plaintext in the process environment. | Prompted credentials go directly to the pinned client. Secrets and reusable Basic authorization remain sensitive in memory. |
| Medium | Report downloads could be staged by mistake. | Added ignore rules for generated report downloads and backups. Check staged content independently. |
| Medium | Model packet safety depended on the caller and repeated JSON keys could be ambiguous. | Rebuild requests from the guide, check numeric bounds, reject ambiguous JSON and validate exact selections locally. No new model capabilities. |
| Medium | SOC-003 depends on Windows field extraction. Timing uncertainty can obscure fresh detections. | Open. See the investigation and backlog below. |
| Low | A cold model exceeded the previous request timeout. | Bounded local deadlines and one in-flight inference. Busy and invalid requests retain deterministic output. |

## Route and storage review

All HTTP routes share the local middleware. Both launch paths bind 127.0.0.1 with proxy headers disabled. Live uses port 8765 and the isolated demo uses 8766. Allowed hosts are localhost and 127.0.0.1 with an optional numeric port. Browser origins must match the HTTP authority. Requests without Origin remain available to local nonbrowser clients. No access tokens or cookies authenticate callers. Interactive OpenAPI pages are disabled.

| Methods and paths | Reviewed behavior |
| --- | --- |
| GET / and /assets | Built files only. Dashboard CSP, frame denial, no sniffing, same-origin resources and no-store responses. |
| GET /health, /ai/status, /rules | Local state, provider labels and reviewed catalog. No backend connection initiated by refresh. |
| GET /dashboard, /incidents, /detections | Fixed time choices or bounded pagination, reviewed public labels and local snapshots. |
| GET /incidents/{id} and suffixes /detail, /risk, /correlations, /timeline | Positive signed 64-bit incident ID, bound SQLite values, bounded evidence and pagination. |
| GET /incidents/{id}/report | Plain text assembled in memory from normalized fields, fixed filename with numeric ID, no user path, raw payload, search ID or command line. Contains sensitive normalized evidence. |
| POST /incidents/{id}/analysis, /summary, /recommendations | Bodyless, validated selection or deterministic fallback. |
| POST /copilot | JSON only, 8192-byte streamed cap and 500-character question limit. Local intents and restricted incident selection. No shell or SPL interpreter. |

One process limits HTTP requests to 600 per minute and investigation requests to 30 per minute. The body read deadline is five seconds. The launcher limits concurrency to 64. A local client can still exhaust these shared limits. Invalid requests may be rejected by the HTTP server before middleware runs. Avoid debug logging.

Database values use SQLite parameter binding. Variable query fragments are internal clauses or a direction selected from ASC and DESC. Search parameters must match complete templates in the client. Keep reviewed SPL in backend/queries.py. The direct export stays at 15 minutes, 300 candidates and at most one scheduled attempt per five minutes. The ingestion query runs sequentially after success. No changes to production SPL in this review.

## AI boundary

Model access defaults to off. Gemini needs explicit provider selection, a model, SOC_ALLOW_EXTERNAL=1 and a key. It receives the same approved guide fields and aggregates as local inference. No free text from operators, logs, addresses, hostnames or event IDs is submitted. Keep external processing off where aggregate export is prohibited. Demo mode disables both providers and Splunk.

Local Ollama uses fixed loopback HTTP. Proxies and redirects are disabled. The daemon must itself be trusted and configured for local execution. The normal Ollama HTTP timeout is 30 seconds with a 33-second outer bound. Gemini retains 10 and 13 seconds. Responses are capped at 65536 bytes and compressed responses rejected. A failed packet is cached for 30 seconds. No automatic retry. The separate synthetic warm-up check has its own longer deadline. The application cannot guarantee daemon memory limits or cancellation of work already accepted.

## Dependency and secret review

The baseline npm audit returned zero reported advisories. OSV batch queries covered all 22 installed Python distributions and returned no advisory matches. pip check reported no broken requirements. No dependency upgrade was needed. Registry and advisory coverage can lag releases. These checks do not verify package integrity or exclude unknown defects.

Gitleaks 8.30.1 was verified against the release asset SHA-256. Local redacted scans used all reachable Git refs and an exported tracked tree. Staged changes were scanned separately. No confirmed credentials were found. Ignored runtime files, unreachable objects, GitHub-side logs and other clones are outside this scope.

Before any public release review the full history, including README.md, AGENTS.md, .env.example, lab TLS and launcher defaults, validation utilities, dashboard topology, usernames, private addresses, certificate fingerprint and historical exercise details. These reveal lab context. Keep the repository private. Review both current and historical material with the owner before publication.

## Timing investigation

Phase 8.2 measured 148.43 seconds median and 249.10 seconds maximum across six Sysmon copies. The wider export excluded 44 negative differences. Earlier aggregate results cannot reconstruct their per-index distribution. In the read-only local database review, all 18 SOC-006 rows across six executions had whole-second event times 0.225 to 0.453 seconds earlier than embedded UTC. Copies agreed on event time. This is consistent with truncation during normalization. It does not explain minute-scale differences. Per-row index times were intentionally discarded.

The Windows Time service on the workstation was stopped. That observation does not establish sensor or indexer clock skew. Both timestamps in the delay calculation originate upstream. No clocks, network settings or services were changed.

The first Phase 8.3 request returned HTTP 401. One authorized retry after cooldown succeeded. The 300-row export was capped. Of 293 Suricata candidates, 201 had negative differences, all greater than -1 second (minimum -0.939 seconds). All 293 had fractional event timestamps. The 92 nonnegative samples had a median of 1.96 seconds and maximum of 2.84 seconds. Precision is plausible for these negatives, but the earlier 44 cannot be reclassified. The seven main candidates had no negative differences and a median of 222.32 seconds, maximum 629.32 seconds. No complete native discovery identity was available to isolate Sysmon forwarding. The grouped diagnostic reached the 3000-event bound with 2635 process events. Its coarse server time relative to the workstation was consistent with an interval of approximately -1.26 to +0.07 seconds including request time and timestamp granularity. This does not measure individual sensor clocks.

### Manual checks using existing records only

1. Record near-simultaneous UTC readings and synchronization state on the workstation, Windows source, indexer and relevant Linux sensors. On Windows use the following read-only commands.

~~~powershell
[DateTimeOffset]::UtcNow.ToString("O")
Get-Service W32Time
w32tm.exe /query /status
w32tm.exe /query /source
~~~

2. On Linux run the following. Use the chrony commands only if already installed.

~~~sh
date -u
timedatectl status
chronyc tracking
chronyc sources -v
~~~

3. In the existing Splunk event viewer compare event time against embedded Sysmon UTC for the same record. Persistent whole-hour offsets suggest time zone extraction issues. Compare indexed time with event time on the same row. Never subtract unrelated group maxima. Subsecond negative values can reflect precision. Larger negative offsets warrant clock and extraction review.
4. With clock agreement established, compare the earliest indexed copy and later copies of the same record. A timely first copy followed by late copies suggests replay. A delayed first copy calls for read-only review of existing forwarding queue, connectivity, VM suspend and indexing history. These intervals include more than network transit. Check source clocks before attributing causation.
5. Use the existing Infrastructure timing breakdown for the next authorized observation. Negative offsets are excluded from latency statistics. Missing fields and capped exports limit the conclusions. Do not resync clocks, change configuration or generate activity for these checks.

## Positive detection backlog

All six rules below have offline regression coverage. None has a confirmed positive live detection in this review. Existing Phase 8.2 SOC-006 verification remains separate.

| Order | Rule | Gap and next evidence needed |
| --- | --- | --- |
| 1 | SOC-003 | Current PowerShell checks depend on extracted EventCode, Image and CommandLine. XML discovery only supplies fields for the six SOC-006 basenames. Review a separate XML adapter offline using synthetic Event ID 1, exact Image, command marker flag, missing fields, parent-only and unrelated negative cases. Never export command lines. Require explicit SPL approval before implementation. |
| 2 | SOC-004 | Validate extracted 4625 and endpoint host identity. Successful logins alone cannot verify the five-failure rule. |
| 3 | SOC-002 | Confirm valid EVE source, destination, TCP and 20 distinct destination ports in the same window. TCP traffic alone is insufficient. |
| 4 | SOC-001 | Verify standard sshd failures and parsed peer grouping across the full 15-minute window. Linux counts alone are insufficient. |
| 5 | SOC-005 | Check the client-first access log format, exact login path, POST and 401 fields. Proxy attribution requires review. |
| 6 | SOC-007 | Confirm the extracted signature ID 1000001 in existing evidence. Keep this validation-only. |

Obtain separate explicit approval for any production SPL change or fresh controlled activity. Keep thresholds, collection bounds and sensor configuration unchanged. Use the project virtual environment for offline regression tests and Chrome smoke tests. Run the frontend build after UI changes.

Phase 8.4 adds POST /incidents/{id}/review for local status and notes. It shares the JSON size limit, requires an exact local Origin and X-SOC-Review header, and checks the current revision under a SQLite write transaction. Notes are sensitive local annotations, excluded from provider packets and report text. The collection interface remains read-only.

POST /ai/ollama-status requires the same origin and investigation budget. Only a configured local Ollama provider can issue the fixed, bounded, proxy-free model inventory check. It returns the configured name and check state. Refreshing the dashboard does not probe the daemon.
