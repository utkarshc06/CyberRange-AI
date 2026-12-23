# Private release checklist

**Publication blocked pending sanitization and explicit approval.** This is a single-operator lab project. The following checks are internal engineering checks. No independent penetration test has been performed.

## December 24, 2026 review

| Area | Result | Decision |
| --- | --- | --- |
| Credentials | Redacted Gitleaks scans of reachable history, tracked snapshot and staged changes returned no findings | Repeat against the exact release artifact. A clean scan cannot rule out every secret |
| Environment disclosure | Earlier revisions contain lab addresses, search username, certificate name and public certificate fingerprint. Private operating instructions still specify a lab route | Keep original history private. Check author names and email addresses before a fresh commit |
| Local files | Live database, backup, certificate and lab.local.toml are ignored. The configuration template has an intentionally unusable pin | Never distribute an entire working directory |
| Images and reports | Eight reviewed synthetic PNGs. No operational database, raw export or private report identified in reachable files | Review every asset again at release time |
| Dependencies | OSV returned no known matches for 22 installed Python distributions. pip check passed. npm audit reported zero vulnerabilities | Repeat before release. These checks exclude OS, VM, browser and model security |
| Functionality | 113 offline tests passed, including a clean archive run. Frontend build and both Chrome flows passed | Keep the four partial rules marked partial. Verify fresh native SOC-003 replay separately |

## Prepare a separate candidate

- [ ] Obtain approval to prepare a new private release repository. Preserve the existing repository and all history unchanged.
- [ ] Export a reviewed allowlist from a fixed commit without .git. Include application source, dependency manifests and lockfile, tests, placeholder templates, security policy, sanitized documentation and reviewed synthetic images only.
- [ ] Replace private operating instructions with generic safety guidance in the candidate. Review lab names, paths, usernames, IPs, certificate information, authorship metadata, timestamps, sample identifiers and disclosure contacts. Confirm redistribution rights.
- [ ] Exclude live and demo databases, sidecars, backups, certificates, settings, capture directories, generated reports, log data, dependency directories and build outputs.
- [ ] Review all files, including binaries and image metadata. Run Gitleaks directory and full-history scans with redaction. Require manual review of any finding.
- [ ] Follow the [setup guide](setup-guide.md) in a clean environment. Run dependency audits, offline tests, production build and Chrome checks. Verify demo mode without credentials or network integrations.
- [ ] Review the exact candidate hash, synthetic images and release notes with the owner. Require explicit approval before any visibility change or external publication.

If a credential is ever identified, stop distribution, notify the owner privately and arrange revocation or rotation. Keep findings out of public issues. See [SECURITY.md](../SECURITY.md).
