# Three lab investigations

These sanitized cases summarize four genuine lab incidents from December 2026. All screenshots in the repository use separate synthetic data. The [operational record](phase-8-5.md) documents the earlier validation.

## SOC-003 · One marker, three observations

An operator printed a harmless literal on monitored Windows. The XML adapter identified an eligible PowerShell process and a matching command-line marker. The incident began at Medium 40. Later collection showed three different indexed fingerprints in the same event second and Medium 48. The analyst left it Investigating.

None of the three stored observations had a native record number. The controlled activity supports detection validation. It cannot prove how many distinct executions the index contains. We retained all three and the existing score. Offline replay tests now cover complete native IDs and a collector restart. Fresh positive live replay remains open.

## SOC-006 · Discovery and repeated indexing

Two separate discovery incidents each had nine indexed observations representing three native process records. The analyst compared the process identities and the indexed comparison score of 40 with the native score of 28. System and user discovery supported T1082 and T1033. The incident timeline and downloaded report were checked in Chrome.

Only operator-confirmed records qualify for lab attribution. Process names alone cannot establish authorization. The cases also explained why an empty 24-hour queue could coexist with historical evidence visible over seven days.

## SOC-007 · Sensor path validation

A single approved echo between isolated VMs matched Suricata signature 1000001. The operator verified the route and marked the incident Resolved. The single observation supports a functioning test path at that time. It carries score zero and no ATT&CK attribution. It says nothing about detection of a multi-port sequence.
