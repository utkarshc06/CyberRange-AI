# CyberRange AI security policy

CyberRange AI is a single-operator lab application. This repository is private. Its controls have been reviewed and regression-tested locally. Production deployment and independent penetration testing are outside this review.

## Reporting a concern

Use GitHub private vulnerability reporting if the repository offers it. Otherwise contact the repository owner through an established private channel. Avoid public issues, pull requests and public attachments. Include the affected commit, component, expected and observed behavior, impact and a minimal synthetic reproduction. Omit raw events, incident exports, browser captures, private network details, identifiers, credentials and tokens.

The maintainer should acknowledge privately, assess impact, reproduce offline and add a regression test. Coordinate release notes and disclosure with the reporter. If a secret may have escaped, notify the credential owner to revoke or rotate it promptly. Removing a file from the latest commit cannot invalidate old copies. History changes require separate approval.

## Safe use

- Run one instance under a dedicated local account on a trusted workstation. Keep loopback ports private. Do not expose the API through proxies, tunnels, port forwarding or a shared workstation.
- Restrict access to SQLite, backups, downloaded reports, browser profiles, lab certificates and process memory. Use OS file permissions and encrypted local storage. Back up before migration and verify integrity. Keep artifacts outside the checkout.
- Use a search-only Splunk identity. Keep certificate validation enabled and verify certificate rotation independently. Use the masked dialog. Avoid debugging HTTP headers, tracing request bodies or pasting secrets into shell history.
- Leave models disabled unless needed. For local use, disable cloud features on the Ollama daemon, verify local model provenance and restrict its network access. Keep external processing disabled unless specifically authorized.
- Review [trust boundaries](docs/threat-model.md) and the [hardening and validation record](docs/security-hardening.md) before modifying collection, provider or deployment settings.
