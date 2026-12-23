# Detection engine

The seven rule definitions and thresholds are summarized in the [README](../README.md#detection-coverage). backend/catalog.py records the review state. A saved alert can exist without any underlying observations available to this application.

## From record to incident

1. Direct mode requests the reviewed 15-minute export at most once every five minutes. At 300 rows the result may be truncated. Separate ingestion totals count a different population.
2. Normalize allowed fields. For SOC-003 the XML path requires Sysmon Event ID 1, exact Image basename powershell.exe or pwsh.exe and a CommandLine marker for EncodedCommand, standalone -enc or FromBase64String. Parent image alone is insufficient. The export carries the xml_ps flag without the temporary command field.
3. Retain each distinct fingerprint. For verified PowerShell XML use computer, positive native record number, Sysmon UTC and allowed executable. For SOC-006 the process kind identifies the approved executable. A same-second timestamp or record number in isolation cannot establish identity.
4. Partition native copies before grouping and frequency scoring. SOC-006 requires three distinct approved commands. Restore copies for audit and use persisted identity to associate later copies after a restart. Missing identity falls back to indexed fingerprints. The additive lookup index leaves historical rows intact.
5. Compute risk locally with the existing weights and thresholds. The indexed comparison explains the effect of copies. Native counts cover identifiable rows only. The investigation view flags truncation beyond 1,000 observations.
6. Map techniques from qualifying observations. PowerShell can support T1059.001 and discovery executables can support T1082 and T1033. A marker alone cannot establish malicious intent. Signature 1000001 carries no attack attribution.

See [case studies](incident-case-studies.md) for the unresolved historical SOC-003 count. Any new production SPL requires explicit review.
