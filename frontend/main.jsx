import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  ShieldCheck,
  LayoutDashboard,
  Layers,
  ScanLine,
  Bot,
  RefreshCw,
  CalendarDays,
  ChevronRight,
  ArrowRight,
  Activity,
  TriangleAlert,
  Search,
  Network,
  Radar,
  Download,
  Send,
  ChevronLeft,
  Clock,
  Server,
  Menu,
  X,
} from "lucide-react";
import "./style.css";
import {
  Pulse,
  Operations,
  Coverage,
  Settings,
  ProviderState,
  firedRecent,
} from "./operations.jsx";

const pages = [
  "Overview",
  "Incidents",
  "Detection rules",
  "SOC Copilot",
  "Infrastructure",
  "MITRE ATT&CK",
  "AI settings",
];
const icons = [LayoutDashboard, Layers, ScanLine, Bot, Network, Radar, Server];
const tones = ["#59d6c1", "#ff886f", "#8aaeff", "#bea2ff"];
const stamp = (t) =>
  new Date(t * 1000).toISOString().slice(0, 19).replace("T", " ") + " UTC";
const api = async (path, body) => {
  const started = performance.now();
  const r = await fetch(path, {
    cache: "no-store",
    signal: AbortSignal.timeout(body ? 36000 : 17000),
    ...(body
      ? {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...(path.endsWith("/review") ? { "X-SOC-Review": "1" } : {}),
          },
          body:
            path === "/copilot" || path.endsWith("/review")
              ? JSON.stringify(body)
              : undefined,
        }
      : {}),
  });
  if (!r.ok)
    throw Error(
      r.status === 409
        ? "Another review was saved. Copy your note and refresh before retrying."
        : r.status === 429
          ? "Request limit reached. Retry in a minute."
          : "Request failed (" + r.status + "). Try again.",
    );
  const result = await r.json();
  if (body && result.mode)
    result.response_ms = Math.round(performance.now() - started);
  return result;
};
function Glyph({ icon: Icon, tone = 0 }) {
  return (
    <span
      className="glyph"
      style={{ color: tones[tone], background: tones[tone] + "15" }}
    >
      <Icon size={19} />
    </span>
  );
}
function Trend({ data }) {
  const { items, start, end } = data;
  const hours = (end - start) / 3600;
  const n = hours === 24 ? 24 : hours / 24;
  const bins = Array(n).fill(0);
  items.forEach(
    (x) =>
      bins[
        Math.min(n - 1, Math.floor(((x.triggered - start) * n) / (end - start)))
      ]++,
  );
  const max = Math.max(4, Math.ceil(Math.max(...bins) / 4) * 4);
  const [hover, set] = useState(null);
  const focused = hover ?? bins.lastIndexOf(Math.max(...bins));
  const label = (i) =>
    stamp(start + ((end - start) * i) / n).slice(
      hours === 24 ? 11 : 5,
      hours === 24 ? 16 : 10,
    );
  return (
    <section className="panel chart">
      <div className="spread">
        <h2>Incident activity</h2>
        <span className="tiny">UTC · {hours === 24 ? "Hourly" : "Daily"}</span>
      </div>
      <div className="mt-4 flex gap-2 items-center text-xs">
        <i className="dot" />
        Latest activity per incident{" "}
        <b className="ml-auto">
          {items.length
            ? (hover === null ? "Peak " : "") +
              label(focused) +
              " · " +
              bins[focused]
            : ""}
        </b>
      </div>
      <div className="plot" onMouseLeave={() => set(null)}>
        {[4, 3, 2, 1, 0].map((i) => (
          <div key={i} style={{ bottom: i * 25 + "%" }} className="gridline">
            <span>{(i * max) / 4}</span>
          </div>
        ))}
        <div className="absolute inset-0 flex">
          {bins.map((v, i) => (
            <div
              key={i}
              className={"column " + (i === focused ? "selected" : "")}
              onMouseEnter={() => set(i)}
              onFocus={() => set(i)}
              onBlur={() => set(null)}
              tabIndex={i === focused ? 0 : -1}
              role="img"
              aria-label={label(i) + " UTC, " + v + " incidents"}
              onKeyDown={(e) => {
                if (["ArrowRight", "ArrowLeft"].includes(e.key)) {
                  e.preventDefault();
                  e.currentTarget.parentElement.children[
                    (i + (e.key === "ArrowRight" ? 1 : n - 1)) % n
                  ].focus();
                }
              }}
            >
              <div style={{ height: (v / max) * 100 + "%" }}>
                {v > 0 && <span>{v}</span>}
              </div>
            </div>
          ))}
        </div>
        {!items.length && (
          <div className="emptyplot">No recorded incidents in this period</div>
        )}
        <div className="scale">
          {Array.from({ length: 6 }, (_, i) => (
            <span key={i}>{label((n * i) / 5)}</span>
          ))}
        </div>
      </div>
    </section>
  );
}
function Severity({ items }) {
  const levels = ["Critical", "High", "Medium", "Low", "Unscored"],
    colors = ["#ff7586", "#ffac70", "#f5d875", "#59d6c1", "#8393ad"];
  let pct = 0;
  const counts = levels.map(
    (l) => items.filter((i) => (i.level || "Unscored") === l).length,
  );
  const stops = counts.map((v, i) => {
    const a = pct;
    pct += (v / (items.length || 1)) * 100;
    return colors[i] + " " + a + "% " + pct + "%";
  });
  return (
    <section className="panel">
      <h2>Severity distribution</h2>
      <div className="riskbody">
        <div
          className="risk-ring"
          style={{
            background: items.length
              ? "conic-gradient(" + stops.join(",") + ")"
              : "#263447",
          }}
        >
          <div>
            <strong>{items.length}</strong>
            <span>Incidents</span>
          </div>
        </div>
        <div className="legend">
          {levels.map((l, i) => (
            <div key={l}>
              <i className="dot" style={{ background: colors[i] }} />
              {l}
              <b>{counts[i]}</b>
              <span className="share">
                {items.length
                  ? Math.round((counts[i] * 100) / items.length) + "%"
                  : "—"}
              </span>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}
const statuses = ["New", "Investigating", "Resolved", "False Positive"];
function Queue({ items, open, more }) {
  const [status, setStatus] = useState("");
  const [min, setMin] = useState("");
  const [q, query] = useState(""),
    [level, filter] = useState("");
  const rows = more
    ? items.slice(0, 5)
    : items.filter(
        (x) =>
          (!status || x.status === status) &&
          (min === "" || (x.score != null && x.score >= Number(min))) &&
          (!level || (x.level || "Unscored") === level) &&
          ("#" + x.id + " " + x.rule).toLowerCase().includes(q.toLowerCase()),
      );
  return (
    <section className="panel">
      <div className="spread flex-wrap gap-3">
        <h2>{more ? "Recent incidents" : "Incident queue"}</h2>
        {more ? (
          <button className="link" onClick={more}>
            View all <ArrowRight />
          </button>
        ) : (
          <div className="filters flex flex-wrap gap-2">
            <label className="control">
              <Search />
              <input
                aria-label="Search rule or ID"
                placeholder="Search rule or ID"
                value={q}
                onChange={(e) => query(e.target.value)}
              />
            </label>
            <select
              aria-label="Severity"
              value={level}
              onChange={(e) => filter(e.target.value)}
            >
              <option value="">All levels</option>
              {["Critical", "High", "Medium", "Low", "Unscored"].map((l) => (
                <option key={l}>{l}</option>
              ))}
            </select>
            <select
              aria-label="Incident status filter"
              value={status}
              onChange={(e) => setStatus(e.target.value)}
            >
              <option value="">All statuses</option>
              {statuses.map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
            <input
              className="control"
              aria-label="Minimum risk score"
              placeholder="Min score"
              type="number"
              min="0"
              max="100"
              value={min}
              onChange={(e) => setMin(e.target.value)}
            />
            <button
              className="link"
              onClick={() => {
                query("");
                filter("");
                setMin("");
                setStatus("");
              }}
            >
              Reset
            </button>
          </div>
        )}
      </div>
      <div className="overflow-auto">
        <table>
          <thead>
            <tr>
              {[
                "Incident",
                "Detection",
                "Risk",
                "Status",
                "Origin",
                "Last activity (UTC)",
                "",
              ].map((h) => (
                <th key={h}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((x) => (
              <tr key={x.id} onClick={() => open(x.id)}>
                <td>
                  <button className="link">#{x.id}</button>
                </td>
                <td>
                  {x.rule}
                  {x.authorized_lab && (
                    <p className="good">Authorized lab validation</p>
                  )}
                </td>
                <td className={x.level}>
                  <i className="dot level-dot" />
                  {x.level || "Unscored"} {x.score}
                </td>
                <td>
                  <span className="case-status">{x.status}</span>
                </td>
                <td>{x.origin}</td>
                <td>{stamp(x.triggered).slice(0, 19)}</td>
                <td>
                  <ChevronRight />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {!rows.length && (
        <div className="empty">
          <Glyph icon={ShieldCheck} />
          <h3>
            {items.length
              ? "No matching incidents"
              : "No incidents in this period"}
          </h3>
          <p>
            {items.length
              ? "Adjust your filters."
              : "Try a longer time range or check collection status."}
          </p>
        </div>
      )}
    </section>
  );
}
function Rules({ rules, items }) {
  const [scope, choose] = useState("");
  const [source, filter] = useState("");
  const visible = rules.filter(
    (r) => (!scope || r.live === scope) && (!source || r.source === source),
  );
  return (
    <>
      <section className="panel">
        <div className="spread flex-wrap gap-3">
          <h2>Reviewed detection catalog</h2>
          <div className="flex gap-2 flex-wrap">
            <select
              aria-label="Validation status"
              value={scope}
              onChange={(e) => choose(e.target.value)}
            >
              <option value="">All validation states</option>
              {["Live verified", "Partial", "Unverified"].map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
            <select
              aria-label="Required source"
              value={source}
              onChange={(e) => filter(e.target.value)}
            >
              <option value="">All sources</option>
              {[...new Set(rules.map((r) => r.source))].map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
          </div>
        </div>
        <p className="mt-3">
          Showing {visible.length} of {rules.length} rules · Partial means
          related telemetry only. Severity is the base signal weight, before
          incident scoring. ATT&amp;CK lists possible mappings.
        </p>
      </section>
      <div className="catalog">
        {visible.map((r) => (
          <section className="panel" key={r.report}>
            <div className="spread gap-2 flex-wrap">
              <span className="tag">{r.source}</span>
              <b
                className={
                  r.live === "Live verified"
                    ? "good"
                    : r.live === "Partial"
                      ? "Medium"
                      : "tiny"
                }
              >
                {r.live}
              </b>
            </div>
            <h2 className="my-3">{r.report}</h2>
            <p>{r.description}</p>
            <dl>
              <dt>Threshold</dt>
              <dd>{r.threshold}</dd>
              <dt>Severity</dt>
              <dd>
                {r.severity} base points{" "}
                {r.severity === 0 && "· Validation only"}
              </dd>
              <dt>ATT&amp;CK</dt>
              <dd>{r.techniques.join(" · ") || "No mapping"}</dd>
              <dt>Review</dt>
              <dd>
                {r.offline} · Direct incidents in snapshot{" "}
                {items.filter((x) => x.detections.includes(r.report)).length}
              </dd>
            </dl>
            <p>{r.limitation}</p>
          </section>
        ))}
      </div>
      {!visible.length && (
        <p role="status">
          No rules match these filters. Choose another source or validation
          state.
        </p>
      )}
    </>
  );
}
function Result({ data }) {
  return (
    <div className="result">
      <span className="tag">
        {!data.mode
          ? "Request failed"
          : data.mode === "ai-prioritized"
            ? data.provider + " · AI prioritization"
            : "Deterministic"}
      </span>
      <div className="flex gap-3 flex-wrap tiny">
        {data.reason === "cached" && <b className="good">Cached selection</b>}
        {data.mode === "deterministic" &&
          data.reason?.startsWith("provider") && (
            <b className="Medium">Deterministic fallback</b>
          )}
        {data.response_ms != null && (
          <span>Response {data.response_ms} ms</span>
        )}
        {data.inference_ms != null && (
          <span>Model request {data.inference_ms} ms</span>
        )}
      </div>
      <h3>{data.answer || data.summary}</h3>
      <p>
        {data.reason} {data.scope}
      </p>
      {data.confidence && (
        <p>
          Evidence confidence · {data.confidence.level} ·{" "}
          {data.confidence.basis}
        </p>
      )}
      {data.assets?.length > 0 && <p>Assets · {data.assets.join(", ")}</p>}
      {data.indicators?.map((x) => (
        <p key={x.source_ip}>
          Observed source · {x.source_ip} ({x.observations})
        </p>
      ))}
      {data.findings?.map((f) => (
        <div className="finding" key={f.rule}>
          <b>{f.rule}</b>
          <p>{f.technical}</p>
          {f.hypothesis && <p>Hypothesis · {f.hypothesis}</p>}
          <p>Benign explanation · {f.false_positive}</p>
          <p>Containment · {f.containment}</p>
          <p>Remediation · {f.remediation}</p>
          <Refs events={f.references} />
        </div>
      ))}
      {data.recommendations?.map((x) => (
        <p key={x}>→ {x}</p>
      ))}
      {data.incidents?.map((x) => (
        <p key={x.incident_id}>
          #{x.incident_id} · {x.rule} · {stamp(x.timestamp)}
        </p>
      ))}
      {data.sources?.map((x) => (
        <div key={x.ip}>
          {x.ip} · {x.failures} failures
          <Refs events={x.references} />
        </div>
      ))}
      {Object.entries(data.factors || {}).map(([k, v]) => (
        <p key={k}>
          {k} +{v.points} · {v.reason}
        </p>
      ))}
      <Refs events={data.events || data.references} />
      {data.truncated && <p>Results limited to the latest records.</p>}
    </div>
  );
}
function Refs({ events }) {
  return events?.length ? (
    <details>
      <summary>Evidence references ({events.length})</summary>
      {events.map((e) => (
        <p key={e.event_id}>
          #{e.incident_id} · {stamp(e.timestamp)} · {e.kind} {e.event_id}
        </p>
      ))}
    </details>
  ) : null;
}
function Review({ d, onSave }) {
  const [note, write] = useState(""),
    [status, pick] = useState(d.incident.status);
  const [saving, wait] = useState(false),
    [message, say] = useState("");
  async function save(e) {
    e.preventDefault();
    wait(true);
    say("");
    try {
      const reviews = await api("/incidents/" + d.incident.id + "/review", {
        status,
        note,
        revision: d.reviews.revision,
      });
      onSave({ ...d, incident: { ...d.incident, status }, reviews });
      write("");
      say("Review saved locally.");
    } catch (error) {
      say(error.message);
    } finally {
      wait(false);
    }
  }
  return (
    <section className="panel">
      <div className="spread">
        <h2>Analyst review</h2>
        <span className="case-status">{d.incident.status}</span>
      </div>
      <p className="my-3">
        Notes stay in local SQLite, separate from evidence, reports and AI. Omit
        credentials and raw logs.
      </p>
      <form onSubmit={save}>
        <textarea
          className="control w-full"
          rows="3"
          maxLength={1000}
          aria-label="Analyst note"
          disabled={saving}
          value={note}
          onChange={(e) => write(e.target.value)}
          placeholder="Record findings or next steps"
        />
        <div className="flex flex-wrap gap-3 items-center mt-3">
          <select
            aria-label="Incident status"
            value={status}
            disabled={saving}
            onChange={(e) => pick(e.target.value)}
          >
            {statuses.map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
          <button
            className="primary"
            disabled={saving || (!note.trim() && status === d.incident.status)}
          >
            Save review
          </button>
          <span role="status">{message}</span>
        </div>
      </form>
      {d.reviews.entries.map((r) => (
        <div className="row" key={r.revision}>
          <div>
            <b>{r.status}</b> <span className="tiny">{stamp(r.recorded)}</span>
            <p className="whitespace-pre-wrap">{r.note}</p>
          </div>
        </div>
      ))}
      {d.reviews.truncated && <p>Showing latest 50 reviews.</p>}
    </section>
  );
}
function Progress({ provider }) {
  const [seconds, increment] = useState(0);
  useEffect(() => {
    const timer = setInterval(() => increment((s) => s + 1), 1000);
    return () => clearInterval(timer);
  }, []);
  return (
    <p role="status" className="mt-3">
      Reviewing evidence · {provider || "Local checks"} · {seconds}s elapsed
    </p>
  );
}
function Detail({ id, back, chat, saved, provider, sync }) {
  const [d, set] = useState(),
    [result, show] = useState(),
    [err, error] = useState(""),
    [busy, wait] = useState(false);
  const [page, turn] = useState(0),
    [events, list] = useState([]);
  const url = "/incidents/" + id;
  useEffect(() => {
    api(url + "/detail")
      .then(set)
      .catch((e) => error(e.message));
  }, [id]);
  useEffect(() => {
    let active = true;
    list([]);
    api(url + "/timeline?limit=21&offset=" + page * 20)
      .then((x) => active && list(x))
      .catch((e) => error(e.message));
    return () => {
      active = false;
    };
  }, [id, page]);
  async function analyze() {
    wait(true);
    error("");
    try {
      show(await api(url + "/analysis", {}));
      sync();
    } catch (e) {
      error(e.message);
    } finally {
      wait(false);
    }
  }
  return (
    <>
      <button className="link" onClick={back}>
        <ChevronLeft /> Back to queue
      </button>
      {err && <p role="alert">{err} Use Refresh to retry.</p>}
      {!d && !err && <p role="status">Loading investigation…</p>}
      {d && (
        <>
          <section className="panel">
            <div className="spread flex-wrap gap-3">
              <h2>{d.incident.rule}</h2>
              <span className="tag">{d.origin}</span>
            </div>
            <p className="my-3">
              {stamp(d.incident.triggered)} · {d.risk.assessment}
            </p>
            <div className="flex flex-wrap gap-2">
              <button className="primary" disabled={busy} onClick={analyze}>
                <Bot />
                {busy ? "Analyzing…" : "Analyze incident"}
              </button>
              <button className="control" onClick={chat}>
                Ask Copilot
              </button>
              <a className="control" href={url + "/report"}>
                <Download />
                Report
              </a>
            </div>
            {busy && (
              <Progress provider={provider.model || provider.provider} />
            )}
            {!busy && result && <Result data={result} />}
          </section>
          <Review
            d={d}
            onSave={(value) => {
              set(value);
              saved();
            }}
          />
          <section className="panel">
            <h2>
              Risk · {d.risk.level || "Unscored"} {d.risk.score}
            </h2>
            {Object.entries(d.risk.factors).map(([k, v]) => (
              <div className="row" key={k}>
                <b>+{v.points}</b>
                <meter aria-label={k} min="0" max="35" value={v.points} />
                {k} · {v.reason}
              </div>
            ))}
            {d.risk.techniques.map((t) => (
              <p key={t.id}>
                {t.id} · {t.name}
              </p>
            ))}
            {d.truncated && <p>Latest 1000 observations only</p>}
          </section>
          <section className="panel">
            <h2>Evidence timeline</h2>
            <p>
              Oldest first · {d.event_counts.indexed} indexed observations in
              snapshot · Inferred links {d.inferred_links.length}
            </p>
            {d.event_counts?.native_rows > 0 && (
              <p className="mt-3">
                {d.event_counts.unique_native} unique native Sysmon ·{" "}
                {d.event_counts.native_duplicates} duplicate Sysmon
              </p>
            )}
            {d.indexed_copies && <p className="mt-3">{d.indexed_copies}</p>}
            {!events.length && !err && <p role="status">Loading timeline…</p>}
            {events.slice(0, 20).map((e) => (
              <div className="row observed" key={e.key || "trigger"}>
                <Clock />
                <div>
                  <b>
                    {e.kind} · {stamp(e.ts)}
                  </b>
                  <p>
                    {[e.src, e.dst, e.host, e.user, e.port, e.key]
                      .filter(Boolean)
                      .join(" · ")}
                  </p>
                  {e.sysmon_event_id && (
                    <p>
                      Sysmon Event ID {e.sysmon_event_id} · Record{" "}
                      {e.record_id || "unavailable"} · {e.sysmon_utc}
                    </p>
                  )}
                  {e.authorized_lab && (
                    <p className="good">Authorized lab validation</p>
                  )}
                  {e.inferred_link && (
                    <p className="inference">
                      Inferred relationship · shared{" "}
                      {e.inferred_link.shared.join(", ")} ·{" "}
                      {e.inferred_link.seconds}s
                    </p>
                  )}
                </div>
              </div>
            ))}
            <div className="spread mt-4">
              <button
                className="control"
                disabled={!page}
                onClick={() => turn(page - 1)}
              >
                Previous
              </button>
              Page {page + 1}
              <button
                className="control"
                disabled={events.length <= 20}
                onClick={() => turn(page + 1)}
              >
                Next
              </button>
            </div>
          </section>
        </>
      )}
    </>
  );
}
function Chat({ items, id, provider, sync }) {
  const [target, select] = useState(id || ""),
    [text, edit] = useState(""),
    [history, set] = useState([]),
    [busy, wait] = useState(false);
  async function ask(q) {
    if (!q.trim() || busy) return;
    wait(true);
    edit("");
    let data;
    try {
      data = await api("/copilot", {
        question: q,
        ...(target ? { incident_id: Number(target) } : {}),
      });
    } catch (e) {
      data = { answer: e.message };
    }
    sync();
    set((h) => [{ q, data, target }, ...h].slice(0, 20));
    wait(false);
  }
  return (
    <section className="panel">
      <div className="spread flex-wrap gap-3">
        <h2>Investigation assistant</h2>
        <select
          aria-label="Incident context"
          value={target}
          onChange={(e) => select(e.target.value)}
        >
          <option value="">All incidents</option>
          {items.map((x) => (
            <option key={x.id} value={x.id}>
              #{x.id} · {x.rule}
            </option>
          ))}
        </select>
      </div>
      <ProviderState provider={provider} />
      <p className="my-4">
        Read-only local evidence · {provider.provider || "Deterministic mode"} ·{" "}
        {provider.external
          ? "Sanitized aggregates may be sent to Gemini"
          : "No external provider configured"}
      </p>
      <form
        className="flex gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          ask(text);
        }}
      >
        <input
          className="control grow min-w-0"
          aria-label="Investigation question"
          maxLength={500}
          placeholder="Ask about an incident or today's activity"
          value={text}
          onChange={(e) => edit(e.target.value)}
        />
        <button
          disabled={busy || !text.trim()}
          className="primary"
          aria-label="Send"
        >
          <Send />
        </button>
      </form>
      <div className="flex flex-wrap gap-2 mt-4">
        {(target
          ? [
              "Why this risk score?",
              "Show related events",
              "Explain PowerShell",
              "What next?",
              "Generate a summary",
            ]
          : ["What happened today?", "Which source IPs have repeated failures?"]
        ).map((q) => (
          <button
            className="control"
            key={q}
            disabled={busy}
            onClick={() => ask(q)}
          >
            {q}
          </button>
        ))}
      </div>
      {busy && <Progress provider={provider.model || provider.provider} />}
      {history.map((x, i) => (
        <div key={history.length - i} className="mt-6">
          <b>
            {x.target ? "#" + x.target + " · " : ""}
            {x.q}
          </b>
          <Result data={x.data} />
        </div>
      ))}
    </section>
  );
}
function App() {
  const [manual, update] = useState(0),
    [page, nav] = useState(0),
    [id, select] = useState(null),
    [hours, range] = useState("24"),
    [tick, refresh] = useState(0);
  const [info, set] = useState(null),
    [error, fail] = useState(""),
    [loading, busy] = useState(false),
    [mobile, menu] = useState(false);
  useEffect(() => {
    let active = true;
    busy(true);
    Promise.all(
      ["/dashboard?hours=" + hours, "/health", "/rules", "/ai/status"].map(
        (url) => api(url),
      ),
    )
      .then(([data, health, rules, provider]) => {
        if (active) {
          set({ data, health, rules, provider });
          fail("");
        }
      })
      .catch((e) => {
        if (active) fail(e.message);
      })
      .finally(() => {
        if (active) busy(false);
      });
    const timer = setTimeout(() => refresh((t) => t + 1), 60000);
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [hours, tick]);
  function go(i, target = null) {
    nav(i);
    select(target);
    menu(false);
    window.scrollTo(0, 0);
    requestAnimationFrame(() =>
      document.querySelector("h1")?.focus({ preventScroll: true }),
    );
  }
  const { data, health, rules, provider } = info || {},
    items = data?.items || [];
  function syncProvider() {
    api("/ai/status")
      .then((provider) => set((prev) => (prev ? { ...prev, provider } : prev)))
      .catch(() => {});
  }
  const title = page === 1 && id ? "Incident #" + id : pages[page];
  const demo = health?.mode === "demo" || location.port === "8766";
  const online = firedRecent(health) && !error;
  const count = (f) => items.filter(f).length;
  const metrics = [
    [
      "Total incidents",
      items.length,
      Layers,
      count((x) => x.status === "New") +
        " new · " +
        count((x) => x.status === "Investigating") +
        " in review",
    ],
    [
      "High & critical",
      count((x) => x.score >= 50),
      TriangleAlert,
      count((x) => x.score >= 75) + " critical",
    ],
    [
      "Direct incidents",
      count((x) => x.origin === "direct"),
      Activity,
      count((x) => x.origin === "fired") + " fired only",
    ],
    [
      "Rules observed",
      new Set(items.flatMap((x) => x.detections)).size,
      ScanLine,
      "Of " + (rules?.length || 0) + " reviewed rules",
    ],
  ];
  useEffect(() => {
    if (mobile) document.querySelector(".visibleNav .active")?.focus();
    function escape(e) {
      if (mobile && e.key === "Escape") {
        menu(false);
        requestAnimationFrame(() =>
          document.querySelector("[aria-label=Navigation]")?.focus(),
        );
      }
    }
    const desktop = window.matchMedia("(min-width:1081px)");
    const close = () => {
      if (desktop.matches) menu(false);
    };
    desktop.addEventListener("change", close);
    window.addEventListener("keydown", escape);
    return () => {
      desktop.removeEventListener("change", close);
      window.removeEventListener("keydown", escape);
    };
  }, [mobile]);
  return (
    <div>
      {mobile && (
        <button
          className="scrim"
          tabIndex={-1}
          aria-label="Dismiss menu"
          onClick={() => menu(false)}
        />
      )}
      <aside className={mobile ? "visibleNav" : ""}>
        <div className="brand">
          <div className="logo">
            <ShieldCheck />
          </div>
          CyberRange <em>AI</em>
          <button
            aria-label="Close navigation"
            className="mobile ml-auto"
            onClick={() => menu(false)}
          >
            <X />
          </button>
        </div>
        <div className="caption">WORKSPACE</div>
        {pages.map((name, i) => {
          const Icon = icons[i];
          return (
            <button
              className={"nav " + (page === i ? "active" : "")}
              key={name}
              aria-current={page === i ? "page" : undefined}
              onClick={() => go(i)}
            >
              <Icon />
              {name}
            </button>
          );
        })}
        <div className="mt-auto">
          <div className="statusbox">
            <div className="flex items-center gap-2">
              <Server /> Collection
            </div>
            <p>
              Fired alerts{" "}
              <span className={online ? "good" : ""}>
                {demo
                  ? "Demo"
                  : error
                    ? "Unknown"
                    : online
                      ? "Online"
                      : "Check"}
              </span>
            </p>
            <p>
              Direct search{" "}
              <span>
                {demo
                  ? "Demo"
                  : error
                    ? "Unknown"
                    : health?.direct?.error
                      ? "Check"
                      : health?.direct
                        ? "Enabled"
                        : "Off"}
              </span>
            </p>
          </div>
        </div>
      </aside>
      <main inert={mobile}>
        <header className="spread">
          <div className="flex gap-3 items-center">
            <button
              className="mobile"
              aria-label="Navigation"
              onClick={() => menu(true)}
            >
              <Menu />
            </button>
            <span className="hidden sm:inline">Security operations</span>
            <ChevronRight className="hidden sm:inline" />
            <b>{pages[page]}</b>
          </div>
          <div className="flex gap-2 items-center">
            <i className={"dot " + (online ? "" : "offline")} />
            {demo
              ? "DEMO · Synthetic"
              : online
                ? "Splunk API verified"
                : "Check connection"}
            <span className="avatar">SOC</span>
          </div>
        </header>
        <article>
          <div className="spread flex-wrap gap-4">
            <div>
              <h1 tabIndex={-1}>{page === 0 ? "Security overview" : title}</h1>
              <p className="mt-1">
                {page === 0
                  ? data
                    ? "Incident snapshot · " + stamp(data.end)
                    : "Local incident snapshot"
                  : page === 3
                    ? "Explore recorded evidence with guided questions."
                    : "CyberRange AI · Local workspace"}
              </p>
            </div>
            <div className="flex gap-2">
              {(page <= 2 || page === 5) && !id && (
                <label className="control">
                  <CalendarDays />
                  <select
                    aria-label="Time range"
                    value={hours}
                    onChange={(e) => {
                      range(e.target.value);
                      set(null);
                    }}
                  >
                    <option value="24">Last 24 hours</option>
                    <option value="168">Last 7 days</option>
                    <option value="720">Last 30 days</option>
                  </select>
                </label>
              )}
              <button
                className="control"
                disabled={loading}
                onClick={() => {
                  refresh((t) => t + 1);
                  update((t) => t + 1);
                }}
              >
                <RefreshCw className={loading ? "animate-spin" : ""} />
                Refresh
              </button>
            </div>
          </div>
          {error && (
            <p role="alert">
              {error}{" "}
              {info
                ? "Showing previous snapshot."
                : "No snapshot available. Use Refresh to retry."}
            </p>
          )}
          {!info && !error && (
            <section className="panel empty" role="status">
              Loading local evidence…
            </section>
          )}
          {info && (
            <>
              {demo && (
                <div className="demo-note">
                  DEMO MODE · Synthetic evidence only · No live collection or AI
                  traffic
                </div>
              )}
              {!demo && health.status !== "ok" && (
                <p role="alert">Alert collection · {health.status}</p>
              )}
              {health.direct?.error && (
                <p role="alert">Direct search · {health.direct.error}</p>
              )}
              {health.direct?.at_cap && (
                <p role="alert">
                  Search reached the row limit. Coverage may be incomplete.
                </p>
              )}
              {data.truncated && (
                <p>Showing the latest 100 incidents in the selected range.</p>
              )}
              {page === 0 && (
                <>
                  <div className="metrics grid grid-cols-2 xl:grid-cols-4 gap-4">
                    {metrics.map(([title, num, Icon, hint], i) => (
                      <section
                        key={title}
                        className="panel metric"
                        style={{ "--accent": tones[i] }}
                      >
                        <div>
                          <p>{title}</p>
                          <strong>{num}</strong>
                          <span className="tiny">{hint}</span>
                        </div>
                        <Glyph icon={Icon} tone={i} />
                      </section>
                    ))}
                  </div>
                  <div className="graphs">
                    <Trend key={hours} data={data} />
                    <Severity items={items} />
                  </div>
                  <Queue
                    items={items}
                    open={(n) => go(1, n)}
                    more={() => go(1)}
                  />
                  <Pulse health={health} open={() => go(4)} />
                </>
              )}
              {page === 1 &&
                (id ? (
                  <Detail
                    key={id + "-" + manual}
                    id={id}
                    provider={provider}
                    sync={syncProvider}
                    saved={() => refresh((v) => v + 1)}
                    back={() => go(1)}
                    chat={() => go(3, id)}
                  />
                ) : (
                  <Queue items={items} open={(n) => go(1, n)} />
                ))}
              {page === 2 && <Rules rules={rules} items={items} />}
              {page === 3 && (
                <Chat
                  items={items}
                  id={id}
                  provider={provider}
                  sync={syncProvider}
                />
              )}
              {page === 4 && (
                <>
                  <Pulse
                    health={health}
                    open={() =>
                      document.querySelector("#collection")?.scrollIntoView()
                    }
                  />
                  <Operations health={health} provider={provider} />
                </>
              )}
              {page === 5 && <Coverage data={data} open={(id) => go(1, id)} />}
              {page === 6 && (
                <Settings
                  provider={provider}
                  check={async () => {
                    const status = await api("/ai/ollama-status", {});
                    set((prev) =>
                      prev ? { ...prev, provider: status } : prev,
                    );
                  }}
                />
              )}
              <footer className="spread flex-wrap gap-2">
                <span>Read-only collection · Local analyst reviews</span>
                <span>Snapshot {stamp(data.end)}</span>
              </footer>
            </>
          )}
        </article>
      </main>
    </div>
  );
}
createRoot(document.getElementById("root")).render(<App />);
