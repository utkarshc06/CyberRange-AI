# Local setup

Use a trusted workstation. The tested environment used Windows, Python 3.15.1 with Tk, Node 24.22.1, npm 12.2.1 and Chrome. Start in the repository root in PowerShell.

~~~powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
npm.cmd --prefix frontend ci
npm.cmd --prefix frontend run build
.\.venv\Scripts\python.exe -m unittest discover -v
.\.venv\Scripts\python.exe -m tests.browser_smoke
.\.venv\Scripts\python.exe -m backend.serve --demo
~~~

Open http://127.0.0.1:8766 and verify DEMO MODE. Stopping the process discards synthetic storage. This path needs no Splunk credentials or model.

## Live lab

1. Provision a search-only account on a dedicated Splunk lab. Confirm access to main, linux, suricata and web_security and the reviewed saved alerts. Verify source formats in the [detection guide](detection-engine.md).
2. Copy lab.example.toml to lab.local.toml only if absent. Set address to the approved lab IPv4 destination on port 8089, name to its certificate identity, username to the search account and validation_source to the approved ICMP source. Confirm the lab route separately before any operator exercise.
3. Obtain the public leaf certificate through the trusted VM console. Save only the public PEM as splunk-lab.pem. Independently verify the SHA-256 digest of the DER certificate and enter the 64 hex digits in sha256. Never disable hostname checks. Keep passwords out of configuration. The masked launcher uses the local TOML settings, independent of .env.example.
4. Stop any existing live collector gracefully. Before upgrading, back up incidents.sqlite3 with SQLite's backup API into protected local storage. Check integrity_check returns ok and foreign_key_check returns no rows on the backup. Rehearse startup on a copy. Preserve the original file and any journals.
5. Optionally configure [Ollama](ai-investigation.md) in the same shell. Run the launcher and enter the password in its masked dialog.

~~~powershell
.\.venv\Scripts\python.exe -m backend.serve --direct
~~~

Open http://127.0.0.1:8765. Omit --direct for fired metadata only. Check mode, last collection and truncation. The live database is incidents.sqlite3 at the project root. Never import demo records. Keep both listeners on loopback. Restart after code or trust configuration changes.
