# CyberRange AI

- Keep Splunk access search-only. Never change configuration, run write commands or automate containment.
- Keep reviewed SPL in backend/queries.py. Never execute user or model supplied SPL.
- Keep TLS and hostname checks enabled. Never commit or log credentials, tokens or raw lab responses.
- Run python -m unittest discover -v offline. Mock the network and keep live checks explicit.
- Check dependency compatibility with Python 3.15 before adding packages. Update README.md as each phase changes.
## Intelligence and investigation

- Keep EVIDENCE fixed to the reviewed 15-minute, 300-row export. Require explicit review of SPL changes before live use. Keep direct searches opt-in and at least five minutes apart.
- Keep fired metadata distinct from direct observations and inferred relationships. Never infer compromise from lab activity or attach ATT&CK techniques from an alert title alone.
- Preserve the seven SOC and ALERT names, threshold boundary tests, event deduplication and additive SQLite migrations. Treat signature 1000001 as validation.
- Generate reports locally from normalized fields only. Never include raw payloads, command lines, authorization headers or search IDs. Keep synthetic fixtures out of the live database.

## AI and dashboard

- Keep model use optional. Require SOC_ALLOW_EXTERNAL=1 for Gemini. Never send logs, questions, event IDs, addresses, credentials or user-controlled strings to a provider.
- Only accept validated selections from approved findings and checks. Keep risk, citations and ATT&CK local. Clearly label deterministic results. No action or query tools.
- Keep the dashboard same-origin on loopback. Never embed secrets or production-like placeholder incidents. Use temporary databases and mocked providers for offline tests.
- Build with npm.cmd --prefix frontend run build after UI changes. Run python -m tests.browser_smoke with Chrome installed and python -m unittest discover -v in the project virtual environment. Keep test servers on loopback and use temporary evidence only.

## Phase 7 collection and demo

- INGESTION was reviewed for a 15-minute index-time window within one hour of event time. Keep it sequential after successful direct collection at most once per five minutes. No searches on dashboard refresh.
- Keep demo data in temporary SQLite on loopback port 8766. Disable all provider and Splunk calls in demo. Label synthetic reports and UI. Never move demo data into live storage.
- Distinguish API verification, inferred source activity and unknown service health. Keep implemented ATT&CK mappings separate from evidence-backed observations.
- Run live validation only with explicit authorization. Keep it out of offline tests. Never change lab forwarding, permissions or sensor configuration. Record gaps honestly.

## Sysmon troubleshooting

- SYSMON_PROFILE and its SYSMON_FIELDS fragment are approved only for explicit grouped diagnostics. Never feed aggregates into the incident store. The user authorized the separate production SYSMON_EVIDENCE XML correction for SOC-006. EVIDENCE is its compatibility alias.
- Ask the operator to perform validation activity manually. The ICMP rule applies to Kali 192.168.19.130 toward Ubuntu 192.168.19.128. Allow for measured forwarding lag before checking.

- Preserve the verified Sysmon XML sourcetype path, Event ID 1, exact Image field, six basenames and three distinct commands per host within five minutes. Preserve the event fingerprint and native record ID separately. Never substitute a ParentImage or an aggregate for a process event.
- Attribute only operator-confirmed records by exact host, record ID, command and UTC. Keep indexed copies visible, preserve scoring and never mark unrelated evidence as authorized.
- The original search missed XML records without pre-extracted EventCode and Image. The corrected export produced a real SOC-006 incident, verified through the dashboard and downloaded report. Allow at least two minutes for forwarding and the next scheduled poll before assessing a manual test.
- On 2026-12-22, the scheduled collector verified direct incident #2 from three distinct new Sysmon records, Medium 28, T1082 and T1033. Chrome verified the timeline and report. Treat these IDs and values as historical validation results only, never as fixtures or a classification rule. Re-indexed copies in #1 carried distinct fingerprints and affected frequency scoring.

## Git workflow for every phase

1. Implement each feature independently. Keep unrelated changes separate.
2. Run relevant tests and regression tests.
3. Review the diff for credentials, sensitive data and unintended changes.
4. Stage only relevant files and inspect the staged diff before committing.
5. Create a descriptive commit using feat, fix, security, test, docs, refactor or chore. Never create artificial commits or fabricate history.
6. Verify the repository is private and push reviewed commits to origin/main. Never force-push or expose sensitive runtime files.
7. Verify that local main and the remote branch match and report the commit hash.

Routine commits and pushes are authorized. Ask for approval for destructive operations, visibility changes, security-sensitive exceptions or unresolved Git conflicts.
