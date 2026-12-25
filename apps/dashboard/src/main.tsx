import { QuickCheck } from "./QuickCheck";
import { week, streamAddress } from "./trend";
import React, { useEffect, useState, useRef, FormEvent } from "react";
import { createRoot } from "react-dom/client";
import {
  ShieldCheck,
  LayoutDashboard,
  Radio,
  ScanLine,
  Bell,
  History,
  Settings,
  Activity,
  Sparkles,
  Sun,
  Moon,
  LogOut,
  ArrowUpRight,
  ArrowRight,
  X,
  Globe2,
  ShieldAlert,
  Download,
  Monitor,
  Network,
  LockKeyhole,
  Search,
  ChevronRight,
  Menu,
  Pause,
  Play,
} from "lucide-react";
import "./style.css";

const pages = [
  "Overview",
  "Live monitor",
  "URL scanner",
  "Alerts",
  "History",
  "Copilot",
  "Intelligence",
  "Settings",
];
const icons = [
  LayoutDashboard,
  Radio,
  ScanLine,
  Bell,
  History,
  Sparkles,
  Network,
  Settings,
];
type Item = {
  id: string;
  seq: number;
  target: string;
  observed: string;
  received: string;
  kind: string;
  origin: string;
  device: string;
  score: number;
  severity: string;
  feedback: "too_low" | "reasonable" | "too_high" | null;
  alert: string;
  coverage: string;
  policy: string;
  reasons: { code: string; text: string; points: number }[];
  facts: Record<
    string,
    { detail: string; status: string; observed: string; ttl: number }
  >;
};
type Pref = { email: string; days: number; network: boolean; muted: boolean };
type Device = { id: string; monitoring: number; created: number };
type Stats = {
  events: number;
  total: number;
  alerts: number;
  high: number;
  trend: { day: string; total: number; high: number }[];
};
const api = async (path: string, method = "GET", data?: unknown) => {
  const token = sessionStorage.token;
  const res = await fetch("/api/v1/" + path, {
    method,
    headers: {
      "Content-Type": "application/json",
      Authorization: "Bearer " + (token || ""),
    },
    body: JSON.stringify(data),
  });
  const value = await res.json();
  if (res.status === 401 && token && token === sessionStorage.token) {
    sessionStorage.removeItem("token");
    location.reload();
  }
  if (!res.ok) throw Error(value.detail || "Request failed");
  return value;
};
function Brand() {
  return (
    <div className="brand">
      <ShieldCheck size={32} />
      NEXUS
    </div>
  );
}
const hosted = !["127.0.0.1", "localhost", "[::1]"].includes(location.hostname);
const signupLabel = hosted
  ? "Create workspace account"
  : "Create local account";
function Login() {
  const [mode, setMode] = useState("loading");
  useEffect(() => {
    api("auth/registration")
      .then((r) => setMode(r.mode))
      .catch(() => setMode("offline"));
  }, []);
  const [quick, setQuick] = useState(false);
  const [newUser, setNew] = useState(false),
    [error, err] = useState(""),
    [busy, setBusy] = useState(false);
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setBusy(true);
    err("");
    try {
      sessionStorage.token = (
        await api(
          "auth/" + (newUser ? "register" : "login"),
          "POST",
          Object.fromEntries(new FormData(e.currentTarget)),
        )
      ).token;
      location.reload();
    } catch (e) {
      err(String(e));
      setBusy(false);
    }
  }
  return (
    <main className="login">
      <section>
        <Brand />
        <small>Browser intelligence</small>
        <h1>
          Understand the risk
          <br />
          behind <em>every link.</em>
        </h1>
        <p>
          Inspect a URL, follow browser activity and review the evidence behind
          each alert.
        </p>
        <div className="row">
          <LockKeyhole /> {hosted ? location.hostname : "Local storage"} ·
          Monitoring off by default
        </div>
      </section>
      {quick ? (
        <QuickCheck back={() => setQuick(false)} />
      ) : (
        <form className="panel" onSubmit={submit}>
          <h2>{newUser ? signupLabel : "Welcome back"}</h2>
          <p>
            {newUser
              ? hosted
                ? "This server retains your history for up to 30 days."
                : "History stays on this computer for up to 30 days."
              : hosted
                ? "Sign in to this workspace."
                : "Sign in to your local workspace."}
          </p>
          <label>
            Email
            <input
              required
              type="email"
              name="email"
              autoComplete="email"
              placeholder="you@example.com"
            />
          </label>
          <label>
            Password
            <input
              name="password"
              type="password"
              required
              minLength={10}
              maxLength={72}
              autoComplete={newUser ? "new-password" : "current-password"}
              placeholder="10 characters or more"
            />
          </label>
          {newUser && mode === "invite" && (
            <label>
              Invitation code
              <input
                name="invitation"
                type="password"
                required
                maxLength={128}
                autoComplete="off"
                placeholder="One-time code from your administrator"
              />
            </label>
          )}
          {mode === "closed" && (
            <p>Registration is closed. Existing users can sign in.</p>
          )}
          {mode === "offline" && (
            <p role="alert">
              Registration unavailable. Check the connection and reload.
            </p>
          )}
          {error && <p role="alert">{error}</p>}
          <button className="primary" disabled={busy}>
            {newUser ? "Create account" : "Sign in"} <ArrowRight />
          </button>
          {(mode === "open" || mode === "invite") && (
            <button
              type="button"
              onClick={() => {
                setNew(!newUser);
                err("");
              }}
            >
              {newUser ? "Back to sign in" : signupLabel}
            </button>
          )}
          {!newUser && (
            <button
              className="link"
              type="button"
              onClick={() => setQuick(true)}
            >
              <ScanLine />
              Check a URL without signing in
            </button>
          )}
        </form>
      )}
    </main>
  );
}
function Trend({ stats }: { stats: Stats }) {
  const days = week();
  const max = Math.max(...stats.trend.map((t) => t.total), 1);
  return (
    <section className="panel">
      <div className="spread">
        <h2>Assessment activity</h2>
        <small>7 days · UTC</small>
      </div>
      <div className="chart">
        {days.map((day) => {
          const v = stats.trend.find((t) => t.day === day);
          return (
            <div key={day}>
              <b>{v?.total || 0}</b>
              <div
                className="bar"
                style={{ height: (96 * (v?.total || 0)) / max }}
              >
                <div style={{ height: (96 * (v?.high || 0)) / max }} />
              </div>
              {new Date(day).toLocaleDateString("en", {
                weekday: "short",
                timeZone: "UTC",
              })}
            </div>
          );
        })}
      </div>
      <div className="legend">
        <i /> Below 50 <i /> High or critical
      </div>
    </section>
  );
}
function currentPage() {
  try {
    return decodeURIComponent(location.hash.slice(1));
  } catch {
    return "";
  }
}
function App() {
  const [page, setPage] = useState(Math.max(0, pages.indexOf(currentPage()))),
    [menu, setMenu] = useState(false);
  const [light, setLight] = useState(localStorage.theme === "light"),
    [stats, setStats] = useState<Stats>(),
    [prefs, setPreferences] = useState<Pref>(),
    [devices, setDevices] = useState<Device[]>([]),
    [diag, setDiagnostics] = useState<Record<string, string>>({});
  const [rows, setRows] = useState<Item[]>([]),
    [selected, setSelected] = useState<Item>(),
    [err, setError] = useState(""),
    [busy, setBusy] = useState(false),
    [search, setSearch] = useState(""),
    [paused, setPaused] = useState(false),
    [before, setBefore] = useState<number[]>([]);
  const [live, setLive] = useState(false),
    [stamp, setStamp] = useState(""),
    [rev, refresh] = useState(0),
    [code, setCode] = useState(""),
    [result, setAnswer] = useState<{
      answer: string;
      citations: string[];
      mode: string;
    }>(),
    [ids, setIds] = useState<string[]>([]),
    [sources, setSources] = useState<string[]>(["reputation", "phishing"]);
  const [question, setQuestion] = useState("");
  const [available, setAvailable] = useState(false);
  const [consent, setConsent] = useState(false);
  useEffect(() => {
    if (page === 5)
      api("copilot/options")
        .then((v) => setAvailable(v.external))
        .catch(() => setAvailable(false));
  }, [page]);
  useEffect(() => {
    setQuestion(
      ids.length === 2
        ? "Compare risk and coverage"
        : ids.length
          ? "Explain the risk and next steps"
          : "Show recent activity",
    );
    setConsent(false);
    setAnswer(undefined);
  }, [ids, page]);
  const dialog = useRef<HTMLDialogElement>(null);
  function go(index: number) {
    location.hash = pages[index];
    setPage(index);
    if (index !== 5) setIds([]);
    setMenu(false);
    setBefore([]);
    setSearch("");
    setPaused(false);
    setRows([]);
    setError("");
    setSelected(undefined);
    setCode("");
    setAnswer(undefined);
  }
  useEffect(() => {
    const route = () => {
      const index = pages.indexOf(currentPage());
      if (index !== page) go(Math.max(index, 0));
    };
    addEventListener("hashchange", route);
    return () => removeEventListener("hashchange", route);
  }, [page]);
  useEffect(() => {
    if (selected) dialog.current?.showModal();
    else dialog.current?.close();
  }, [!!selected]);
  useEffect(() => {
    let done = false,
      ws: WebSocket,
      retry: number,
      last = 0,
      cursor: number | "latest" = "latest",
      attempts = 0;
    function connect() {
      ws = new WebSocket(streamAddress(location.origin));
      ws.onopen = () =>
        ws.send(JSON.stringify({ token: sessionStorage.token, after: cursor }));
      ws.onmessage = (e) => {
        const msg = JSON.parse(e.data);
        if (done) return;
        cursor = msg.seq;
        if (msg.kind === "history_cleared" || msg.kind === "resync_required") {
          setSelected(undefined);
          setRows([]);
          setAnswer(undefined);
          setIds([]);
          setBefore([]);
          setCode("");
          setPaused(false);
        }
        last = Date.now();
        setLive(true);
        attempts = 0;
        if (msg.kind !== "heartbeat") refresh((v) => v + 1);
      };
      ws.onclose = (event) => {
        if (done) return;
        if (event.code === 1008) {
          // Check the bearer session before discarding it on a policy closure.
          void api("preferences").catch(() => {});
        }
        setLive(false);
        if (!done)
          retry = window.setTimeout(
            connect,
            Math.min(30000, 1000 * 2 ** attempts++) + Math.random() * 700,
          );
      };
    }
    connect();
    const timer = setInterval(() => {
      if (Date.now() - last > 12000) {
        setLive(false);
        if (ws.readyState === 1) ws.close();
      }
      if (!document.hidden) refresh((v) => v + 1);
    }, 10000);
    return () => {
      done = true;
      clearInterval(timer);
      clearTimeout(retry);
      ws.close();
    };
  }, []);
  useEffect(() => {
    if (paused) return;
    let stale = false;
    const path =
      (page === 1 ? "events" : page === 3 ? "alerts" : "assessments") +
      "?q=" +
      encodeURIComponent(search) +
      (before.length ? "&before=" + before.at(-1) : "");
    const timer = setTimeout(
      async () => {
        try {
          const [stats, list, pref, dev, health, item] = await Promise.all([
            api("dashboard"),
            api(path),
            api("preferences"),
            api("devices"),
            page === 6 ? api("diagnostics") : {},
            selected ? api("assessments/" + selected.id) : undefined,
          ]);
          if (!stale) {
            setStats(stats);
            setRows(list);
            setPreferences(pref);
            setDevices(dev);
            setDiagnostics(health);
            if (item) setSelected(item);
            setStamp(new Date().toLocaleTimeString());
            setError((prev) => (prev.startsWith("Sync failed") ? "" : prev));
          }
        } catch (e) {
          if (!stale) setError("Sync failed · " + String(e));
        }
      },
      search ? 240 : 80,
    );
    return () => {
      stale = true;
      clearTimeout(timer);
    };
  }, [page, rev, search, paused, before, selected?.id]);
  const [clearNotice, setClearNotice] = useState("");
  const [sessionNotice, setSessionNotice] = useState("");
  async function run(fn: () => Promise<void>) {
    setBusy(true);
    setError("");
    try {
      await fn();
      refresh((v) => v + 1);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  function save(fields: Partial<Pref>) {
    run(async () => {
      setPreferences(
        await api("preferences", "PATCH", { ...prefs, ...fields }),
      );
      if (fields.network === false) setSources([]);
      if (fields.network === true) setSources(["reputation", "phishing"]);
    });
  }
  function scan(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const url = new FormData(e.currentTarget).get("url");
    run(async () => {
      setSelected(await api("assessments", "POST", { url, sources: prefs?.network ? sources : [] }));
    });
  }
  const scanner = (
    <>
      {hosted && (
        <p>
          Scanning sends the full URL to {location.hostname}. Remove private
          paths, passwords and access tokens first.
        </p>
      )}
      <form onSubmit={scan} className="scan">
        <Globe2 />
        <input
          aria-label="URL"
          name="url"
          type="url"
          required
          maxLength={4096}
          placeholder="https://example.com"
        />
        <button disabled={busy} className="primary">
          <ScanLine />
          {busy ? "Working…" : "Scan URL"}
        </button>
      </form>
    </>
  );
  function list(items: Item[]) {
    return items.length ? (
      items.map((r) => (
        <button className="entry" key={r.id} onClick={() => setSelected(r)}>
          <span className="tile">
            <Globe2 />
          </span>
          <span className="grow">
            <strong>{r.target}</strong>
            <small>
              {r.kind} · {new Date(r.observed).toLocaleString()}
            </small>
          </span>
          {page === 3 && <span>{r.alert}</span>}
          <span className={"badge " + r.severity}>
            {r.score} · {r.severity}
          </span>
          <ChevronRight />
        </button>
      ))
    ) : (
      <div className="empty">
        <Activity />
        <h3>
          {search
            ? "No matching records"
            : page === 3
              ? "No alerts"
              : page === 1
                ? "Waiting for browser events"
                : "No assessments yet"}
        </h3>
        {page === 1
          ? "Pair a browser in Settings and enable monitoring."
          : page === 3
            ? "High-risk assessments will appear here."
            : "Scan a URL or connect a browser to get started."}
      </div>
    );
  }
  return (
    <div className={"shell " + (light ? "light" : "")}>
      <aside className={menu ? "open" : ""}>
        <Brand />
        <small>Workspace</small>
        {pages.map((title, i) => {
          const Icon = icons[i];
          return (
            <button
              key={i}
              aria-label={title}
              className={page === i ? "active" : ""}
              onClick={() => go(i)}
            >
              <Icon />
              {title}
              {i === 3 && !!stats?.alerts && <b>{stats.alerts}</b>}
            </button>
          );
        })}
        <footer>
          <p>{prefs?.email}</p>
          <button
            onClick={() =>
              run(async () => {
                await api("auth/logout", "POST");
                sessionStorage.clear();
                location.href = "/";
              })
            }
          >
            <LogOut />
            Sign out
          </button>
        </footer>
      </aside>
      <main>
        <header>
          <button
            aria-label="Navigation"
            className="menu"
            onClick={() => setMenu(!menu)}
          >
            <Menu />
          </button>
          <div className="grow">
            NEXUS <span> / </span> {pages[page]}
          </div>
          <small className="time">{stamp && "Synced " + stamp}</small>
          <span className={"status " + (live ? "ok" : "")}>
            ● {paused ? "Paused" : live ? "Live" : "Reconnecting"}
          </span>
          <button
            aria-label="Switch theme"
            onClick={() => {
              localStorage.theme = light ? "dark" : "light";
              setLight(!light);
            }}
          >
            {light ? <Moon /> : <Sun />}
          </button>
        </header>
        <article>
          <div className="spread">
            <h1>{pages[page]}</h1>
            {page === 0 && (
              <button onClick={() => go(7)}>
                <Monitor />
                {devices.length} paired <ArrowUpRight />
              </button>
            )}
            {page === 1 && (
              <button onClick={() => setPaused(!paused)}>
                {paused ? <Play /> : <Pause />}
                {paused ? "Resume" : "Pause"}
              </button>
            )}
          </div>
          {err && <p role="alert">{err}</p>}
          {!stats || !prefs ? (
            <p>Loading workspace…</p>
          ) : (
            <>
              {page === 0 && (
                <>
                  {scanner}
                  <div className="cards">
                    {[
                      ["Assessments", stats.total, ScanLine],
                      ["Browser events", stats.events, Activity],
                      ["High or critical", stats.high, ShieldAlert],
                      ["Unread alerts", stats.alerts, Bell],
                    ].map(([label, value, Icon]: any, i) => (
                      <button
                        className="panel metric"
                        key={label}
                        onClick={() => go([4, 1, 4, 3][i])}
                      >
                        <Icon />
                        <span>{label}</span>
                        <strong>{value}</strong>
                      </button>
                    ))}
                  </div>
                  <div className="split">
                    <Trend stats={stats} />
                    <section className="panel">
                      <h2>Browser monitoring</h2>
                      <div className="row">
                        <span className="tile">
                          <Radio />
                        </span>
                        {devices.filter((d) => d.monitoring).length} enabled of{" "}
                        {devices.length} paired
                      </div>
                      <p>
                        Collect origins and redirect metadata only. History
                        expires after {prefs.days} days.
                      </p>
                      <button className="link" onClick={() => go(7)}>
                        Manage devices <ArrowRight />
                      </button>
                    </section>
                  </div>
                  <section className="panel">
                    <div className="spread">
                      <h2>Recent activity</h2>
                      <button className="link" onClick={() => go(4)}>
                        View history <ArrowRight />
                      </button>
                    </div>
                    {list(rows.slice(0, 5))}
                  </section>
                </>
              )}
              {page === 2 && (
                <section className="panel">
                  <h2>Inspect a link</h2>
                  <p>
                    The server checks the full URL. Only the origin and
                    indicators are retained. No page is visited.
                  </p>
                  {scanner}
                  <h3>Optional network checks</h3>
                  {prefs.network ? (
                    <>
                      <p>
                        Selected checks disclose the hostname to DNS and the TLS
                        endpoint or the registered domain to RDAP. Reputation
                        downloads HaGeZi TIF Mini from GitHub and checks the
                        hostname on the server. Phishing downloads the
                        Phishing.Database list from GitHub for an exact hostname
                        advisory. Neither list receives your URL. Both lists are selected by default when network checks are enabled; you can deselect them before scanning.
                      </p>
                      {["dns", "tls", "rdap", "reputation", "phishing"].map(
                        (s) => (
                          <label key={s}>
                            <input
                              type="checkbox"
                              checked={sources.includes(s)}
                              onChange={() =>
                                setSources(
                                  sources.includes(s)
                                    ? sources.filter((x) => x !== s)
                                    : [...sources, s],
                                )
                              }
                            />
                            {s.toUpperCase()}
                          </label>
                        ),
                      )}
                    </>
                  ) : (
                    <button onClick={() => go(7)}>
                      Disabled · Change in Settings <ArrowRight />
                    </button>
                  )}
                </section>
              )}
              {[1, 3, 4, 5].includes(page) && (
                <section className="panel">
                  <div className="row">
                    <Search />
                    <input
                      aria-label="Filter domains"
                      value={search}
                      onChange={(e) => {
                        setSearch(e.target.value);
                        setBefore([]);
                      }}
                      placeholder="Filter by domain"
                    />
                    {page === 4 && (
                      <button
                        onClick={() =>
                          run(async () => {
                            const blob = new Blob(
                              [
                                JSON.stringify(
                                  await api("exports", "POST"),
                                  null,
                                  2,
                                ),
                              ],
                              { type: "application/json" },
                            );
                            const a = document.createElement("a");
                            a.href = URL.createObjectURL(blob);
                            a.download = "nexus-history.json";
                            a.click();
                            setTimeout(() => URL.revokeObjectURL(a.href), 1000);
                          })
                        }
                      >
                        <Download />
                        Export
                      </button>
                    )}
                  </div>
                  {page === 3 && (
                    <p>
                      Risk ≥ 50 · One alert per origin every 30 minutes ·{" "}
                      {prefs.muted ? "Muted" : "Enabled"}
                    </p>
                  )}
                  {page === 5 ? (
                    <>
                      <h2>
                        {ids.length ? "Selected evidence" : "My activity"}
                      </h2>
                      <p>
                        {ids.length
                          ? "Compare up to two records or ask about the checks behind a score."
                          : "Ask about retained history or select assessments below. The domain filter only narrows the selection list."}
                      </p>
                      <div className="prompts">
                        {(ids.length
                          ? [
                              "Explain the risk",
                              "What did TLS and reputation show?",
                              "How old is this domain?",
                              "What are my next steps?",
                            ]
                          : [
                              "Show recent activity",
                              "Show alerts today",
                              "List redirects in the last 7 days",
                              "Show highest scoring scans",
                            ]
                        ).map((prompt) => (
                          <button
                            key={prompt}
                            disabled={busy}
                            onClick={() => {
                              setQuestion(prompt);
                              setConsent(false);
                              setAnswer(undefined);
                            }}
                          >
                            {prompt}
                          </button>
                        ))}
                      </div>
                      <form
                        onSubmit={(e) => {
                          e.preventDefault();
                          const external =
                            available && ids.length > 0 && consent;
                          setConsent(false);
                          setAnswer(undefined);
                          run(async () =>
                            setAnswer(
                              await api("copilot/query", "POST", {
                                ids,
                                question,
                                external,
                                consent: external,
                              }),
                            ),
                          );
                        }}
                      >
                        <input
                          aria-label="Question"
                          name="question"
                          maxLength={500}
                          disabled={busy}
                          onChange={(e) => {
                            setQuestion(e.target.value);
                            setAnswer(undefined);
                            setConsent(false);
                          }}
                          value={question}
                          required
                        />
                        {available && ids.length > 0 && (
                          <label>
                            <input
                              type="checkbox"
                              checked={consent}
                              disabled={busy}
                              onChange={(e) => setConsent(e.target.checked)}
                            />
                            For this question only, send selected scores, signal
                            codes and check statuses to OpenAI to prioritize
                            advice. API fees may apply.
                          </label>
                        )}
                        <button
                          className="primary"
                          disabled={busy || !question.trim()}
                        >
                          Ask Copilot
                        </button>
                      </form>
                      {result && (
                        <>
                          <small>Answer mode · {result.mode}</small>
                          <p role="status" className="answer">
                            {result.answer}
                          </p>
                          {result.citations.map((id, i) => (
                            <button
                              key={id}
                              onClick={() =>
                                run(async () =>
                                  setSelected(await api("assessments/" + id)),
                                )
                              }
                            >
                              [{i + 1}] View evidence · {id.slice(0, 8)}
                            </button>
                          ))}
                        </>
                      )}
                      <h3>Choose assessments</h3>{" "}
                      {ids.length > 0 && (
                        <button
                          disabled={busy}
                          onClick={() => {
                            setIds([]);
                            setAnswer(undefined);
                          }}
                        >
                          Clear selection ({ids.length})
                        </button>
                      )}
                      <div className="choices">
                        {" "}
                        {rows.map((r) => (
                          <label key={r.id}>
                            <input
                              type="checkbox"
                              disabled={
                                busy || (!ids.includes(r.id) && ids.length >= 2)
                              }
                              checked={ids.includes(r.id)}
                              onChange={() => {
                                setIds(
                                  ids.includes(r.id)
                                    ? ids.filter((id) => id !== r.id)
                                    : [...ids, r.id],
                                );
                                setAnswer(undefined);
                              }}
                            />
                            {r.target} · {new Date(r.observed).toLocaleString()}
                          </label>
                        ))}
                        {!rows.length && <p>No matching assessments.</p>}
                      </div>{" "}
                    </>
                  ) : (
                    list(rows)
                  )}
                  <div className="spread">
                    {before.length > 0 && (
                      <button onClick={() => setBefore(before.slice(0, -1))}>
                        Newer
                      </button>
                    )}
                    {rows.length === 50 && (
                      <button
                        onClick={() => setBefore([...before, rows[49].seq])}
                      >
                        Older
                      </button>
                    )}
                  </div>
                </section>
              )}
              {page === 6 && (
                <section className="panel">
                  <h2>{hosted ? "Server diagnostics" : "Local diagnostics"}</h2>
                  <p>
                    Network checks are{" "}
                    {prefs.network ? "available by request" : "disabled"}.
                    Provider connectivity is measured during a scan.
                  </p>
                  {Object.entries(diag).map(([k, v]) => (
                    <div className="line" key={k}>
                      {k.replaceAll("_", " ")}
                      <strong>{v}</strong>
                    </div>
                  ))}
                </section>
              )}
              {page === 7 && (
                <>
                  <section className="panel">
                    <h2>Paired browsers</h2>
                    <p>
                      Load the unpacked extension, then enter a one-time code in
                      its popup. Monitoring starts off.
                    </p>
                    <button
                      className="primary"
                      onClick={() =>
                        run(async () =>
                          setCode((await api("devices/code", "POST")).code),
                        )
                      }
                    >
                      Generate pairing code
                    </button>
                    {code && (
                      <p>
                        Valid once for 5 minutes · <code>{code}</code>
                      </p>
                    )}
                    {devices.map((d) => (
                      <div key={d.id} className="line">
                        Browser {d.id.slice(0, 8)} ·{" "}
                        {d.monitoring ? "Enabled" : "Off"}
                        <button
                          onClick={() =>
                            run(async () => {
                              await api("devices/" + d.id, "DELETE");
                            })
                          }
                        >
                          Unlink
                        </button>
                      </div>
                    ))}
                  </section>
                  <section className="panel">
                    <h2>Privacy & alerts</h2>
                    <label>
                      Keep history for{" "}
                      <select
                        value={prefs.days}
                        onChange={(e) => {
                          const days = +e.target.value;
                          if (
                            days >= prefs.days ||
                            confirm("Delete older records now?")
                          )
                            save({ days });
                        }}
                      >
                        {[1, 7, 14, 30].map((n) => (
                          <option key={n} value={n}>
                            {n} days
                          </option>
                        ))}
                      </select>
                    </label>
                    <label>
                      <input
                        type="checkbox"
                        checked={!!prefs.network}
                        onChange={(e) => save({ network: e.target.checked })}
                      />
                      Allow optional DNS, TLS, RDAP, reputation and phishing
                      checks per scan
                    </label>
                    <label>
                      <input
                        type="checkbox"
                        checked={!!prefs.muted}
                        onChange={(e) => save({ muted: e.target.checked })}
                      />
                      Mute new high-risk alerts
                    </label>
                    <h3>Dashboard sessions</h3>
                    <p>
                      Keep this session and all paired extensions connected.
                    </p>
                    <button
                      disabled={busy}
                      onClick={() =>
                        run(async () => {
                          setSessionNotice("");
                          const result = await api(
                            "auth/other-sessions",
                            "DELETE",
                          );
                          setSessionNotice(
                            "Other sessions signed out · " + result.revoked,
                          );
                        })
                      }
                    >
                      Sign out other sessions
                    </button>
                    {sessionNotice && <p role="status">{sessionNotice}</p>}
                    <h3>Saved activity</h3>
                    <p>
                      Remove scans, visits, redirects and alerts. This also
                      unlinks browsers, cancels pairing codes and signs out
                      other dashboard sessions. Your account and preferences
                      stay. Exports and backups remain separate.
                    </p>
                    <button
                      className="danger"
                      disabled={busy}
                      onClick={() => {
                        if (
                          !confirm(
                            "Clear all saved history and unlink every browser? This cannot be undone.",
                          )
                        )
                          return;
                        run(async () => {
                          setClearNotice("");
                          const response = await api("me/history", "DELETE");
                          setCode("");
                          setDevices([]);
                          setRows([]);
                          setSelected(undefined);
                          setIds([]);
                          setAnswer(undefined);
                          setSessionNotice("");
                          setClearNotice(
                            "History cleared · Records removed: " +
                              response.removed,
                          );
                        });
                      }}
                    >
                      Clear history and unlink browsers
                    </button>
                    {clearNotice && <p role="status">{clearNotice}</p>}
                    <h3>Delete account</h3>
                    <button
                      className="danger"
                      onClick={() => {
                        if (
                          confirm(
                            "Permanently delete this account, its paired devices and all history?",
                          )
                        )
                          run(async () => {
                            await api("me/data", "DELETE");
                            sessionStorage.clear();
                            location.href = "/";
                          });
                      }}
                    >
                      Delete account and data
                    </button>
                  </section>
                </>
              )}
            </>
          )}
        </article>
      </main>
      <dialog ref={dialog} onCancel={() => setSelected(undefined)}>
        {selected && (
          <>
            <div className="spread">
              <small>Assessment · {selected.policy}</small>
              <button aria-label="Close" onClick={() => setSelected(undefined)}>
                <X />
              </button>
            </div>
            <h2>{selected.target}</h2>
            <p>
              {selected.kind} · {new Date(selected.observed).toLocaleString()}{" "}
              {selected.device && "· Browser " + selected.device.slice(0, 8)}
            </p>
            {selected.origin && <p>Redirected from {selected.origin}</p>}
            <div className="spread">
              <strong className={"badge " + selected.severity}>
                {selected.severity === "Unverified" ? "Unverified · " + selected.score + " observed points" : selected.score + "/100 · " + selected.severity}
              </strong>
              Coverage {selected.coverage}
            </div>
            {selected.facts.phishing?.status === "match" && (
              <p role="alert">
                <strong>Phishing.Database lists this host.</strong> Avoid
                entering information. A fresh listing is strong warning evidence; older assessments may use a different policy.
              </p>
            )}
            {Object.keys(selected.facts).length === 0 ? (
              <p>Structure only. No network evidence was requested.</p>
            ) : (
              Object.values(selected.facts).some((f) =>
                [
                  "pending",
                  "stale",
                  "unavailable",
                  "blocked",
                  "disabled",
                  "unsupported",
                ].includes(f.status),
              ) && (
                <p>
                  Evidence incomplete. Review the status of each check below.
                </p>
              )
            )}
            <h3>Risk factors</h3>
            {selected.reasons.length ? (
              selected.reasons.map((r) => (
                <div key={r.code} className="line">
                  {r.text}
                  <strong>+{r.points}</strong>
                </div>
              ))
            ) : (
              <p>No scored indicators.</p>
            )}
            {["dns", "tls", "rdap", "reputation", "phishing"].map((s) => {
              const f = selected.facts[s];
              return (
                <div className="line" key={s}>
                  <strong>{s.toUpperCase()}</strong>
                  <span>
                    {f?.status || "Not requested"} {f?.detail}
                    {f?.observed && (
                      <small>{new Date(f.observed).toLocaleString()}</small>
                    )}
                  </span>
                </div>
              );
            })}
            <p>
              A missing listing does not rule out threats. This score is a
              heuristic, not a probability or a guarantee of safety.
            </p>
            <fieldset className="rating" disabled={busy}>
              <legend>How does this score look?</legend>
              <small>
                Optional. Saved with this assessment in your workspace. Your
                rating doesn’t change the score or train a model.
              </small>
              <div>
                {(["too_low", "reasonable", "too_high"] as const).map(
                  (value) => (
                    <button
                      key={value}
                      aria-pressed={selected.feedback === value}
                      onClick={() =>
                        run(async () => {
                          const updated = await api(
                            "assessments/" + selected.id + "/feedback",
                            "PUT",
                            {
                              rating:
                                selected.feedback === value ? null : value,
                              score: selected.score,
                            },
                          );
                          setSelected((current) =>
                            current?.id === updated.id ? updated : current,
                          );
                        })
                      }
                    >
                      {
                        {
                          too_low: "Too low",
                          reasonable: "Looks right",
                          too_high: "Too high",
                        }[value]
                      }
                    </button>
                  ),
                )}
              </div>
              {selected.feedback && (
                <small role="status">
                  Rating saved. Select it again to remove it.
                </small>
              )}
            </fieldset>
            {selected.alert && (
              <div className="row">
                {["read", "dismissed"].map((state) => (
                  <button
                    key={state}
                    onClick={() =>
                      run(async () => {
                        await api(
                          "alerts/" + selected.id + "?state=" + state,
                          "PATCH",
                        );
                        setSelected(undefined);
                      })
                    }
                  >
                    {state === "read" ? "Mark read" : "Dismiss"}
                  </button>
                ))}
              </div>
            )}
            <button
              className="primary"
              onClick={() => {
                setIds([selected.id]);
                go(5);
              }}
            >
              <Sparkles />
              Explain with Copilot
            </button>
          </>
        )}
      </dialog>
    </div>
  );
}
createRoot(document.getElementById("root")!).render(
  sessionStorage.token ? <App /> : <Login />,
);
