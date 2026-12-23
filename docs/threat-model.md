# Threat model

## Assets and assumptions

Protect search credentials, provider keys, incident confidentiality, evidence provenance, scoring integrity and availability of collection. Trust the operator, workstation OS, installed Python and JavaScript packages, browser profile and local configuration. Treat sites in other tabs, telemetry fields, alert names and model output as untrusted. A compromised local account can read the API or database and alter settings.

## Data flow and boundaries

| Flow | Controls | Residual exposure |
| --- | --- | --- |
| Sensors to Splunk | Existing lab configuration, independently managed | Clock offsets, replay, extraction failures and sensor downtime |
| Splunk to collector | Search-only account, HTTPS, pinned lab peer and hostname, fixed searches and windows, bounded responses | The account's effective permissions and server configuration require operator review |
| Collector to SQLite | Normalized fields, fingerprint replay guard, native identity checks, parameterized values, separate fired metadata | Sensitive local identifiers, incomplete native identities, unencrypted files |
| SQLite to browser | Loopback, host and origin gates, bounded snapshots, no-store, same-origin resource policy | No per-user authentication. Local processes and browser extensions remain trusted |
| Browser to local report | Numeric incident ID, fixed download name, generated text, no caller filesystem path | Download persists outside the application |
| Analysis to model | Optional, fixed destinations, guide phrases and aggregate integers only, no redirects or environment proxies | Counts and time spans can disclose patterns. A local daemon controls its own egress |
| Model back to analysis | Strict selection validation, locally derived checks, risk, citations and ATT&CK | A valid ranking can still be misleading. Analyst review remains necessary |
| Working tree to GitHub | Private remote, selective staging, ignored artifacts, redacted secret scans | Filename changes and unrecognized secrets can escape automated detection |

## Abuse and failure cases

A remote site might attempt to read an incident through the browser. Same-origin checks, Fetch Metadata and no CORS grants limit this path. A local program can omit browser headers. A flood can exhaust the shared process request budget. Collection runs independently but shares CPU and disk.

Untrusted logs may contain instructions. Only allowlisted observations contribute to model inputs. Questions and log strings stay local. The model has no query, command, containment or filesystem tools. Malformed or unavailable responses use deterministic analysis. Do not equate detection or attribution with compromise.

A delayed copy can appear to be a new action. Complete Sysmon identities are matched across stored evidence, while partial identities use fingerprints. The 300-row export and 1,000-observation incident scope can omit context. A missing finding is inconclusive.

## Out of scope

The application does not secure a compromised OS, enforce enterprise identity or tenant separation, authenticate the local Ollama daemon, administer Splunk or automatically change infrastructure. A wider deployment needs a separate threat model and review.
