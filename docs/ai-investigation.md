# Local investigation assistance

The default investigation works deterministically. To test local inference, install Ollama, provision qwen3:4b locally and start the daemon on loopback with cloud access disabled. Model acquisition may require a separate download. Configure the application shell before starting the live launcher.

~~~powershell
$env:SOC_PROVIDER = 'ollama'
$env:SOC_MODEL = 'qwen3:4b'
$env:SOC_ALLOW_EXTERNAL = '0'
.\.venv\Scripts\python.exe -m backend.check_ollama
~~~

The check uses synthetic inputs. Verify the local service at http://127.0.0.1:11434 and use the [live launcher](setup-guide.md) only in an authorized lab. Demo mode always disables inference.

## Reading a response

1. Check provider availability, then select an incident and request analysis. Model availability alone proves no inference.
2. Inspect the provider, response time, cache state and cited observations. A cached answer reused an earlier result. A deterministic answer can appear when inference is disabled, busy, invalid or timed out.
3. Compare each suggested check with the timeline. Copilot explains risk from local factors. An analyst decides whether to record follow-up.

Treat log text as untrusted. Only approved options cross the model boundary. The application validates selections and owns evidence references, wording, scoring and ATT&CK mapping. There are no query, shell or containment tools. Keep external providers disabled. The restricted interface limits what the model can explain.

Historical local SOC-003 selections took 3.181 and 2.854 seconds on different evidence sets. A historical SOC-006 request took 11.733 seconds. These individual timings depend on machine load and model state.
