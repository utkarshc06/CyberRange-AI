# CyberRange AI portfolio

## Resume bullets

- Built a Python, FastAPI, SQLite and React SOC dashboard integrating Splunk telemetry across Windows Sysmon, Linux, Suricata and Nginx.
- Implemented seven detection rules with deterministic risk scoring and MITRE ATT&CK mapping, validating three rules against genuine lab telemetry.
- Added native Sysmon deduplication and constrained Ollama investigation assistance, with 113 passing regression tests and Chrome workflow checks.

## LinkedIn announcement draft

How many processes ran when a SIEM shows nine events? In one CyberRange AI investigation, native Sysmon identities showed three executions. Counting the copies had pushed the comparison score from 28 to 40.

I built a local SOC workbench to make those decisions visible. Analysts can trace the risk factors, review a timeline and record their findings. A local model can prioritize approved checks while the application keeps control of scoring and citations.

Three of seven rules have positive lab matches. The other four remain on my validation list. My next question is how much Windows ingestion delay comes from the first delivery versus repeated indexing.

The accompanying demonstration uses synthetic data. I’d welcome feedback from analysts on what they check first when a SIEM shows repeated events.

## 60-second explanation

I built CyberRange AI to answer a question I kept running into in a security lab. How do I know whether a repeated alert represents more activity or another copy of the same event? My Python collector reads bounded searches from Splunk. The dashboard shows the observations, the risk calculation and the evidence behind each technique. In a discovery case I traced nine indexed observations to three native records. The score fell from an indexed comparison of 40 to 28 while every observation stayed available. I also integrated a local model for suggesting investigation checks. It can choose from reviewed options, and the application controls the citations. Three rules have genuine positive matches. The other four still need qualifying telemetry. I can demonstrate the entire review flow using an isolated synthetic database.

## Five-minute demonstration

| Elapsed | Action and talking point |
| --- | --- |
| 0:00–0:35 | Open the isolated demo and point out the synthetic banner. Show the activity range and severity breakdown. |
| 0:35–1:10 | Filter Incidents by severity. Reset, find #1 and open it. Explain what an indexed observation establishes. |
| 1:10–2:10 | Read the timeline in order. Compare observed facts with inferred links. Open risk factors. Explain the separate historical nine-to-three case without presenting it as the displayed incident. |
| 2:10–2:50 | Select Investigating, add a synthetic review note, save and download the demo report. Explain why annotations stay separate. |
| 2:50–3:30 | Analyze the incident and ask Copilot why it received that score. Identify deterministic mode and explain how a validated local selection differs. |
| 3:30–4:15 | Show MITRE ATT&CK and the rule catalog. Filter to Live verified and explain the historical scope of that label. |
| 4:15–5:00 | Show Infrastructure. Explain unknown health and the collection cap. Close with the four partial rules and the unresolved latency question. |

## Engineering challenges

| Challenge | Decision | Remaining uncertainty |
| --- | --- | --- |
| Re-indexing inflated frequency | Partition by complete native identity and restore indexed copies for review | Older PowerShell rows lack identity |
| Windows XML lacked extracted fields | Match exact XML elements and preserve a verified-path flag | Fresh replay still needs live verification |
| Model output could imply unsupported facts | Validate choices and construct citations locally | Relevance still needs analyst judgment |
| Delayed delivery can hide a match | Surface timing samples, cutoff and truncation | Matched first-arrival records are needed |

## Twenty interview questions

1. **Why Splunk and SQLite together?** Splunk provides indexed search. SQLite preserves a local investigation and analyst review across polls.
2. **What does a fired alert prove?** A saved alert fired. Its title alone cannot establish an underlying process or technique.
3. **Why bound collection?** A fixed window and row cap limit work on a shared VM host. They also create measurable coverage limits.
4. **What distinguishes a copy?** Two different fingerprints can carry the same complete native process identity.
5. **Why include UTC?** A host can reuse record numbers. Time and executable help disambiguate them.
6. **What if the native ID is missing?** Retain distinct fingerprints and explain that unique execution count is uncertain.
7. **How do you handle late copies?** Look up persisted native identity across polls and restarts before attaching evidence.
8. **Why preserve all observations?** They support audit and allow an analyst to investigate repeated indexing.
9. **How was score inflation tested?** Replay copies, compare the unique score with a single execution and check that audit evidence survives.
10. **Why avoid retroactive merging?** The historical PowerShell rows share a second but lack sufficient native identifiers.
11. **How did you address XML extraction?** Match process creation and exact Image and CommandLine elements while excluding parent-only matches.
12. **What qualifies as discovery?** Three distinct approved process names on one host within five minutes.
13. **How is ATT&CK assigned?** Local mapping uses observed behavior. For example, whoami supports T1033.
14. **Why does the ICMP case score zero?** The signature validates the sensor route and supplies no compromise evidence.
15. **How do you handle prompt injection?** Keep untrusted content outside the choice interface and reject responses outside the approved schema.
16. **What happens if Ollama times out?** A labeled deterministic response keeps the investigation usable.
17. **How do you protect the Splunk connection?** Verify the certificate identity and pin, use a masked credential prompt and restrict searches.
18. **How do you investigate lag?** Compare embedded UTC, parsed time and first index time on the same event. Separate later copies.
19. **How do you protect live evidence in tests?** Use temporary storage, mocked providers and a demo-mode check before capture.
20. **What would you validate next?** Confirm PowerShell replay with complete native IDs and obtain authorized qualifying observations for the four partial rules.

The [validation matrix](validation-matrix.md) separates implemented behavior, offline tests and historical live results.
