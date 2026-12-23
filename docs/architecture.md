# Architecture and trust boundaries

The React client uses a same-origin FastAPI API on loopback. The local operator and workstation form the access boundary. See the [threat model](threat-model.md) before handling evidence.

~~~mermaid
flowchart LR
  W[Windows Security and Sysmon] --> S[Splunk]
  L[Linux sshd] --> S
  E[Suricata EVE] --> S
  N[Nginx access] --> S
  S -->|Pinned TLS| C[Scheduled collector]
  C --> F[Fired metadata]
  C -->|Opt in| D[Bounded direct observations]
  D --> R[Normalize and detect]
  R --> DB[(Local SQLite)]
  F --> DB
  DB --> A[FastAPI]
  A --> UI[React investigator]
  A -->|Approved choices only| O[Optional local Ollama]
~~~

## Separation of concerns

- backend/queries.py owns the search allowlist. The collector runs a sequential ingestion measurement after successful direct collection. Refreshing a page reads local state.
- backend/intelligence.py identifies candidates and separates indexed copies for detection. backend/evidence.py retains fingerprint-level observations, associations and incident detail. Incomplete identifiers limit confidence.
- Analyst reviews are separate from collected facts. The local report uses normalized fields. Protect reports, SQLite and backups as private data.
- The optional inference boundary accepts a constrained selection. Local code renders approved text and computes scores, citations and technique mappings.
- Demo startup uses temporary storage and disables both integrations. The browser smoke harness also exercises mocked states in a separate temporary application.

Operate one live collector. A bounded window can miss delayed events, and a capped export may omit qualifying groups. No background remediation runs.
