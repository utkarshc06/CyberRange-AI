import React from "react";
import {
  Monitor,
  Server,
  Globe,
  Radio,
  ShieldCheck,
  ArrowDown,
  Database,
  Activity,
} from "lucide-react";

const sources = [
  ["main", "Windows / Sysmon", Monitor],
  ["linux", "Linux authentication", Server],
  ["suricata", "Suricata", Radio],
  ["web_security", "Juice Shop / Nginx", Globe],
];
const num = (v) => (v == null ? "—" : v.toLocaleString());
const date = (t) =>
  t
    ? new Date(typeof t === "number" ? t * 1000 : t)
        .toISOString()
        .slice(0, 19)
        .replace("T", " ") + " UTC"
    : "—";
const stale = (t) => !t || Date.now() / 1000 - t > 660;

export function Pulse({ health, open }) {
  const t = health.telemetry,
    demo = health.mode === "demo";
  return (
    <section className="panel pulse">
      <div className="spread flex-wrap gap-2">
        <h2 className="flex items-center gap-2">
          <Activity className="good" />
          {demo ? "Synthetic sample" : "Indexed events · 15 min"}
        </h2>
        <button className="link" onClick={open}>
          Collection details →
        </button>
      </div>
      <div className="readings">
        {[
          ["Total", t?.total],
          ["Events / second", t?.per_second],
          ...sources.map(([key]) => [key, t?.counts?.[key]]),
        ].map(([label, value]) => (
          <div key={label}>
            <p>{label}</p>
            <b>{num(value)}</b>
            {label !== "Total" &&
              label !== "Events / second" &&
              value != null && (
                <progress
                  aria-label={label + " share"}
                  max={Math.max(1, t.total)}
                  value={value}
                />
              )}
          </div>
        ))}
      </div>
      <p>
        {demo
          ? "Isolated demo · no live ingestion"
          : !health.direct
            ? "Start with --direct to collect telemetry."
            : "Last successful count · " +
              date(t?.last_success) +
              " · " +
              (t?.error
                ? "Last sample retained"
                : !t?.last_success
                  ? "Awaiting sample"
                  : stale(t.last_success)
                    ? "Stale sample"
                    : "One-hour event-time bound")}
      </p>
      {t?.error && <p role="alert">{t.error}</p>}
    </section>
  );
}
function Rows({ values }) {
  return Object.entries(values).map(([key, v]) => (
    <div className="spread diagnostic" key={key}>
      <p>{key}</p>
      <b>{v ?? "—"}</b>
    </div>
  ));
}
export function firedRecent(health) {
  const age = Date.now() - Date.parse(health?.last_success);
  return health?.status === "ok" && age >= 0 && age < 180000;
}
function IngestionTrend({ history = [] }) {
  const [source, pick] = React.useState("total");
  const values = history.map((x) =>
    source === "total" ? x.total : x.counts[source],
  );
  const peak = Math.max(1, ...values.filter((x) => x != null));
  return (
    <section className="panel">
      <div className="spread gap-3 flex-wrap">
        <h2>Ingestion trend</h2>
        <select
          aria-label="Trend source"
          value={source}
          onChange={(e) => pick(e.target.value)}
        >
          <option value="total">All indexes</option>
          {sources.map(([key, label]) => (
            <option key={key} value={key}>
              {label}
            </option>
          ))}
        </select>
      </div>
      <p className="mt-2">
        Last 24 successful polls this session · overlapping 15-minute counts ·
        UTC
      </p>
      {history.length < 2 ? (
        <p className="empty">
          Two successful counts are needed to show a trend.
        </p>
      ) : (
        <>
          <div className="samplebars">
            {history.map((x, i) => (
              <div key={x.ts} title={date(x.ts) + " · " + num(values[i])}>
                {values[i] == null ? (
                  "—"
                ) : (
                  <i style={{ height: (values[i] / peak) * 100 + "%" }} />
                )}
              </div>
            ))}
          </div>
          <div className="spread tiny">
            <span>{date(history[0].ts).slice(11, 19)}</span>
            <span>Latest {num(values.at(-1))}</span>
            <span>{date(history.at(-1).ts).slice(11, 19)}</span>
          </div>
          <details>
            <summary>Poll times and values</summary>
            {history.map((x, i) => (
              <div key={x.ts} className="spread">
                <p>{date(x.ts)}</p>
                <b>{num(values[i])}</b>
              </div>
            ))}
          </details>
        </>
      )}
    </section>
  );
}
export function Operations({ health, provider }) {
  const d = health.direct || {},
    t = health.telemetry || {},
    demo = health.mode === "demo";
  return (
    <>
      <section className="panel">
        <h2>Service checks</h2>
        <Rows
          values={{
            "Splunk fired-alert API": demo
              ? "Demo · disabled"
              : firedRecent(health)
                ? "Verified at last poll"
                : health.status === "ok"
                  ? "Stale result"
                  : "Unverified",
            "Direct export": demo
              ? "Demo · disabled"
              : !health.direct
                ? "Disabled"
                : d.error
                  ? "Failed"
                  : !d.last_success
                    ? "Pending"
                    : stale(d.last_success)
                      ? "Stale result"
                      : "Verified at last collection",
            "Sysmon discovery rows": demo
              ? "Simulated"
              : d.native_rows == null
                ? "Unknown"
                : num(d.native_rows) + " at last export",
          }}
        />
        <ProviderState provider={provider} />
        <p>
          Model availability is checked in AI settings. Source services require
          separate verification.
        </p>
      </section>
      {!demo && <IngestionTrend history={health.history} />}
      <section className="panel" id="collection">
        <h2>Collection diagnostics</h2>
        <div className="grid md:grid-cols-2 gap-x-10">
          <Rows
            values={{
              "Last fired poll success": date(health.last_success),
              "Last direct success": date(d.last_success),
              "Next direct search": d.running ? "Running" : date(d.next_search),
              "Last telemetry success": date(t.last_success),
              "Direct collection": demo
                ? "Synthetic"
                : !health.direct
                  ? "Disabled"
                  : d.error
                    ? "Error"
                    : d.running
                      ? "Searching"
                      : d.last_success
                        ? "Scheduled"
                        : "Waiting",
            }}
          />
          <Rows
            values={{
              "Export candidates": d.rows,
              "Unique fingerprints": d.unique_candidates,
              "Native Sysmon rows": d.native_rows,
              "Unique Sysmon records": d.unique_native,
              "Duplicate Sysmon rows": d.native_duplicates,
              "Median ingestion delay (s)": d.ingestion_delay?.median_seconds,
              "Maximum delay (s)": d.ingestion_delay?.max_seconds,
              "Delay samples": d.ingestion_delay?.samples,
              "Negative delays excluded": d.ingestion_delay?.negative,
              "Retained in window": d.retained,
              "Matching groups": d.matches,
              "New incidents": d.created,
              "New observations": d.new_observations,
            }}
          />
        </div>
        <p className="mt-3">
          Counts reflect the last successful search. Overlapping matches can
          repeat. No automatic backfill.
        </p>
        {d.at_cap && (
          <p role="alert">
            300-row cap reached. Busy indexes may hide other signals.
          </p>
        )}
        {d.error && <p role="alert">{d.error}</p>}
      </section>
      <section className="panel">
        <h2>Lab topology</h2>
        <p className="mt-2">
          {demo
            ? "Synthetic sources only."
            : "Logical data flows. Index activity suggests telemetry availability. Source services are unverified."}
        </p>
        <div className="topology">
          {sources.map(([key, label, Icon]) => {
            const count = t.counts?.[key],
              delay = d.delay_by_index?.[key],
              active = count > 0 && !stale(t.last_success) && !t.error;
            return (
              <div key={key}>
                <Icon />
                <b>{label}</b>
                <p>
                  {key} · {num(count)}
                </p>
                <p className={active ? "good" : ""}>
                  {demo
                    ? "Simulated"
                    : !t.last_success
                      ? "Unknown"
                      : stale(t.last_success) || t.error
                        ? "Stale"
                        : active
                          ? "Index active"
                          : "No recent row"}
                </p>
                <p>{num(d.candidates_by_index?.[key])} candidates</p>
                {key === "main" && (
                  <p>{num(d.unique_native)} unique native discovery events</p>
                )}
                <p>Median delay (s) · {num(delay?.median_seconds)}</p>
                {delay && !demo && d.candidates_by_index?.[key] > 0 && (
                  <details>
                    <summary>Timing sample</summary>
                    <p>Maximum (s) {num(delay.max_seconds)}</p>
                    <p>Nonnegative {num(delay.samples)}</p>
                    <p>Negative under 1 s {num(delay.negative_subsecond)}</p>
                    <p>
                      Negative 1 s or more {num(delay.negative_at_least_second)}
                    </p>
                    <p>Missing {num(delay.missing)}</p>
                  </details>
                )}
              </div>
            );
          })}
        </div>
        <div className="flow">
          <ArrowDown />
          <div>
            <Database />
            <b>{demo ? "Simulated data" : "Splunk Enterprise"}</b>
            <p>{demo ? "No connection" : "Pinned lab connection · TLS 8089"}</p>
            <p>
              {demo
                ? "Synthetic"
                : firedRecent(health)
                  ? "Fired API verified at last poll"
                  : "API unverified"}
            </p>
          </div>
          <ArrowDown />
          <div>
            <ShieldCheck />
            <b>CyberRange AI</b>
            <p>Local SQLite · {demo ? "Demo 8766" : "Loopback 8765"}</p>
          </div>
        </div>
      </section>
    </>
  );
}
export function Coverage({ data, open }) {
  const rows = data.coverage.map((t) => ({
    ...t,
    ids: data.items.filter((i) => i.techniques.includes(t.id)).map((i) => i.id),
  }));
  return (
    <section className="panel">
      <h2>MITRE ATT&amp;CK coverage</h2>
      <div className="grid grid-cols-2 gap-3 my-5">
        <div className="coverage">
          <p>Implemented techniques</p>
          <strong>{rows.length}</strong>
        </div>
        <div className="coverage">
          <p>Observed in selected incidents</p>
          <strong>{rows.filter((t) => t.ids.length).length}</strong>
        </div>
      </div>
      <p>
        Mapped behavior in the selected incident snapshot. Fired metadata and
        ICMP validation alone contribute no techniques.
      </p>
      {rows.map((t) => (
        <div className="row technique" key={t.id}>
          <b className="tag w-24 shrink-0">{t.id}</b>
          <div>
            <h3>{t.name}</h3>
            <p>Implemented</p>
            <progress
              aria-label={t.id + " observed incidents"}
              max={Math.max(data.items.length, 1)}
              value={t.ids.length}
            />
          </div>
          <div className="ml-auto text-right">
            {t.ids.length ? (
              <>
                <b className="good">{t.ids.length} observed</b>
                <div className="flex flex-wrap gap-2 justify-end">
                  {t.ids.slice(0, 5).map((i) => (
                    <button className="link" key={i} onClick={() => open(i)}>
                      #{i}
                    </button>
                  ))}
                </div>
              </>
            ) : (
              <p>Not observed</p>
            )}
          </div>
        </div>
      ))}
    </section>
  );
}
export function ProviderState({ provider: p }) {
  return (
    <div className="provider-state">
      <strong>
        {p.provider === "ollama"
          ? "Ollama · " + p.model
          : p.provider || "Deterministic only"}
      </strong>
      <span>
        {p.provider === "ollama"
          ? p.busy
            ? "Inference in progress"
            : p.availability
          : "Ollama disabled"}
      </span>
      {p.checked && (
        <span className="tiny">Last checked {date(p.checked)}</span>
      )}
    </div>
  );
}
export function Settings({ provider: p, check }) {
  const [busy, wait] = React.useState(false),
    [error, fail] = React.useState("");
  async function verify() {
    wait(true);
    fail("");
    try {
      await check();
    } catch (e) {
      fail(e.message);
    } finally {
      wait(false);
    }
  }
  return (
    <section className="panel">
      <h2>AI provider settings</h2>
      <ProviderState provider={p} />
      {p.provider === "ollama" && (
        <button className="control" disabled={busy} onClick={verify}>
          {busy ? "Checking…" : "Check local model"}
        </button>
      )}
      {error && <p role="alert">{error}</p>}
      <p className="my-3">
        An installed model confirms local availability. Only successful analysis
        verifies inference.
      </p>
      <Rows
        values={{
          "Active provider": p.provider || "None",
          Configuration: p.configuration,
          "Last connection result": p.last_attempt,
          "Deterministic fallback": p.fallback ? "Active" : "Available",
          "External aggregates": p.external ? "Authorized" : "Disabled",
        }}
      />
      <h3 className="mt-6">Local Ollama</h3>
      <p>
        Set SOC_PROVIDER to ollama and SOC_MODEL to an installed local model.
        Start the local daemon on port 11434 with cloud disabled.
      </p>
      <h3 className="mt-5">Gemini</h3>
      <p>
        Set SOC_PROVIDER to gemini, SOC_MODEL and SOC_ALLOW_EXTERNAL=1. Supply
        GEMINI_API_KEY via a secret manager. Never enter credentials in chat.
      </p>
      <p className="mt-5">
        Restart the backend after configuration. Models rank reviewed checks
        only. Every incident retains its local risk calculation.
      </p>
    </section>
  );
}
