import { FormEvent, useEffect, useState } from "react";
import { NavLink, Route, Routes, useNavigate } from "react-router-dom";
import { api, getToken, setToken } from "./services/api";

type Overview = {
  browser_events: number;
  website_analyses: number;
  high_risk_sites: number;
  unread_notifications: number;
  recent_analyses: Array<{ domain: string; classification: string; risk_score: number; created_at: string }>;
};

const navItems = [
  ["Overview", "/"],
  ["Browser Monitor", "/monitor"],
  ["Security Center", "/security"],
  ["Website Intelligence", "/websites"],
  ["AI Assistant", "/assistant"],
  ["Content Research", "/research"],
  ["Activity History", "/activity"],
  ["Threat Intelligence", "/threats"],
  ["Model Performance", "/models"],
  ["Risk History", "/risk-history"],
  ["Domain Reputation", "/reputation"],
  ["Intelligence Trends", "/trends"],
  ["Automation", "/automation"],
  ["Notifications", "/notifications"],
  ["Devices", "/devices"],
  ["Privacy Controls", "/privacy"],
  ["Settings", "/settings"],
];

function Login({ onLogin }: { onLogin: () => void }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setLoading(true);
    setError("");
    try {
      const response = await api<{ access_token: string }>("/api/v1/auth/login", {
        method: "POST",
        body: JSON.stringify({ email, password }),
      });
      setToken(response.access_token);
      onLogin();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="login-shell">
      <form className="login-card" onSubmit={submit}>
        <div className="brand-mark">N</div>
        <p className="eyebrow">NEXUS Intelligence</p>
        <h1>Sign in to your workspace</h1>
        <label>Email<input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required /></label>
        <label>Password<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required /></label>
        {error && <p className="error">{error}</p>}
        <button className="primary" disabled={loading}>{loading ? "Signing in..." : "Sign in"}</button>
        <p className="muted">No account yet? Register through the API or extension setup.</p>
      </form>
    </main>
  );
}

function Stat({ label, value, accent }: { label: string; value: number; accent?: string }) {
  return <article className="stat"><span>{label}</span><strong style={accent ? { color: accent } : undefined}>{value}</strong></article>;
}

function Overview() {
  const [data, setData] = useState<Overview | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    api<Overview>("/api/v1/analytics/overview").then(setData).catch((err) => setError(err.message));
  }, []);
  return (
    <Page title="Overview" subtitle="Operational intelligence across your workspace">
      {error && <div className="error-panel">{error}</div>}
      {data ? (
        <>
          <section className="stats-grid">
            <Stat label="Browser events" value={data.browser_events} />
            <Stat label="Website analyses" value={data.website_analyses} />
            <Stat label="High-risk sites" value={data.high_risk_sites} accent="#fb7185" />
            <Stat label="Unread alerts" value={data.unread_notifications} accent="#fbbf24" />
          </section>
          <section className="panel">
            <div className="panel-heading"><div><p className="eyebrow">Recent activity</p><h2>Latest website assessments</h2></div></div>
            {data.recent_analyses.length ? (
              <div className="table">
                <div className="table-row table-head"><span>Domain</span><span>Classification</span><span>Risk</span></div>
                {data.recent_analyses.map((item, index) => (
                  <div className="table-row" key={`${item.domain}-${index}`}><span>{item.domain}</span><span className={`badge ${item.classification}`}>{item.classification.replace("_", " ")}</span><span>{item.risk_score}</span></div>
                ))}
              </div>
            ) : <Empty label="No website analyses yet" />}
          </section>
        </>
      ) : !error ? <Loading /> : null}
    </Page>
  );
}

function Page({ title, subtitle, children }: { title: string; subtitle: string; children?: React.ReactNode }) {
  return <main className="page"><header className="page-header"><div><p className="eyebrow">NEXUS Intelligence</p><h1>{title}</h1><p>{subtitle}</p></div></header>{children}</main>;
}

function Loading() { return <div className="panel"><p className="muted">Loading live workspace data...</p></div>; }
function Empty({ label }: { label: string }) { return <div className="empty"><p>{label}</p></div>; }

function DataPage({ title, path, empty }: { title: string; path: string; empty: string }) {
  const [items, setItems] = useState<any[]>([]);
  const [error, setError] = useState("");
  useEffect(() => {
    api<any>(path).then((data) => setItems(Array.isArray(data) ? data : data.items || [])).catch((err) => setError(err.message));
  }, [path]);
  return (
    <Page title={title} subtitle="Live data from the NEXUS backend">
      {error && <div className="error-panel">{error}</div>}
      {!error && !items.length ? <Empty label={empty} /> : (
        <section className="panel">
          <pre className="data-view">{JSON.stringify(items, null, 2)}</pre>
        </section>
      )}
    </Page>
  );
}

function WebsiteIntelligence() {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState<any>(null);
  const [history, setHistory] = useState<any>(null);
  const [error, setError] = useState("");
  async function submit(event: FormEvent) {
    event.preventDefault();
    setError("");
    setHistory(null);
    try {
      const analysis = await api<any>("/api/v1/analyze/url", { method: "POST", body: JSON.stringify({ url }) });
      setResult(analysis);
      try {
        setHistory(await api(`/api/v1/intelligence/history?domain=${encodeURIComponent(analysis.domain)}`));
      } catch (err) {
        setError(`Analysis was saved, but domain history could not be loaded: ${err instanceof Error ? err.message : "request failed"}`);
      }
    }
    catch (err) { setError(err instanceof Error ? err.message : "Analysis failed"); }
  }
  return (
    <Page title="Website Intelligence" subtitle="Evidence-based URL checks; HTTPS and low heuristic risk are not trust guarantees">
      <section className="panel"><form className="inline-form" onSubmit={submit}><input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://example.com" required /><button className="primary">Analyze URL</button></form></section>
      {error && <div className="error-panel">{error}</div>}
      {result && <section className="panel result-card">
        <span className={`badge ${result.classification}`}>{result.classification.replace("_", " ")}</span>
        <h2>{result.domain}</h2><strong className="risk">{result.risk_score}/100</strong>
        <p>Heuristic confidence (not calibrated): {result.confidence}% · Threat status: {result.threat_status} · Reputation: {result.reputation.status}</p>
        <p>{result.reputation.note}</p>
        {result.reputation.source_timestamps?.map((item: { provider: string; timestamp: string }) => <p key={`${item.provider}-${item.timestamp}`}>{item.provider} source timestamp: {item.timestamp}</p>)}
        <p>{result.confidence_basis}</p>
        <p>{result.explanation}</p>
        <h3>Evidence</h3><ul>{result.evidence.map((item: string) => <li key={item}>{item}</li>)}</ul>
        <p>TLS transport: {result.tls.https ? "HTTPS" : "HTTP"} · Certificate validation: {result.tls.certificate_status}</p>
        {result.certificate && <><h3>TLS certificate evidence</h3><p>Status: {result.certificate.status} · Revocation: {result.certificate.revocation_status}</p>{result.certificate.issuer && <p>Issuer: {result.certificate.issuer.join(" / ")}</p>}{result.certificate.not_after && <p>Not after: {result.certificate.not_after}</p>}{result.certificate.error && <p>{result.certificate.error}</p>}</>}
        {result.evidence_correlation && <><h3>Unified evidence</h3><p>{result.evidence_correlation.recommended_user_action}</p><pre className="data-view">{JSON.stringify(result.evidence_correlation, null, 2)}</pre></>}
        <p>URL features: {JSON.stringify(result.url_features)}</p>
        <p>Similar brand names: {result.similar_domains.length ? result.similar_domains.join(", ") : "None detected"}</p>
        <p>Redirect assessment: {JSON.stringify(result.redirect_analysis)}</p>
        {result.model_prediction && <p>Model prediction ({result.model_prediction.model_version}): {result.model_prediction.prediction}, probability {Math.round(result.model_prediction.malicious_probability * 100)}%</p>}
      </section>}
      {history && <section className="panel"><h2>Domain history: {history.domain}</h2><p>Saved reputation: {history.reputation.status}; these are user-scoped observations captured at analysis time, not a live verdict.</p><p>{history.total} previous assessment(s)</p></section>}
    </Page>
  );
}

function DomainReputation() {
  const [domain, setDomain] = useState("");
  const [data, setData] = useState<any>(null);
  const [error, setError] = useState("");
  async function submit(event: FormEvent) {
    event.preventDefault();
    setError("");
    try { setData(await api(`/api/v1/intelligence/history?domain=${encodeURIComponent(domain)}`)); }
    catch (err) { setError(err instanceof Error ? err.message : "Could not load domain history"); }
  }
  return <Page title="Domain Reputation" subtitle="User-scoped saved observations; provider lookups run only when explicitly enabled">
    <section className="panel"><form className="inline-form" onSubmit={submit}><input value={domain} onChange={(event) => setDomain(event.target.value)} placeholder="example.com" required /><button className="primary">Check history</button></form></section>
    {error && <div className="error-panel">{error}</div>}
    {data && <section className="panel"><h2>{data.domain}</h2><p>Reputation: {data.reputation.status}</p><p>{data.reputation.note}</p><p>{data.total} saved assessment(s)</p><pre className="data-view">{JSON.stringify(data.assessments, null, 2)}</pre></section>}
  </Page>;
}

function Assistant() {
  const [url, setUrl] = useState("");
  const [text, setText] = useState("");
  const [question, setQuestion] = useState("");
  const [allowExternal, setAllowExternal] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState("");
  async function submit(event: FormEvent) {
    event.preventDefault();
    setError("");
    try { setResult(await api("/api/v1/assistant/query", { method: "POST", body: JSON.stringify({ url: url || null, text: text || null, question, allow_external_processing: allowExternal }) })); }
    catch (err) { setError(err instanceof Error ? err.message : "Analysis failed"); }
  }
  return (
    <Page title="AI Assistant" subtitle="Grounded content analysis; webpage text is untrusted and answers must be supported by supplied content">
      <section className="panel"><form className="stack-form" onSubmit={submit}><label>Website URL (optional)<input value={url} onChange={(event) => setUrl(event.target.value)} placeholder="https://example.com" /></label><label>Webpage text (optional)<textarea value={text} onChange={(e) => setText(e.target.value)} rows={8} /></label><label>Question<input value={question} onChange={(e) => setQuestion(e.target.value)} required /></label><label><input type="checkbox" checked={allowExternal} onChange={(event) => setAllowExternal(event.target.checked)} /> Allow an explicitly configured external LLM to process this text</label><button className="primary">Ask NEXUS</button></form></section>
      {error && <div className="error-panel">{error}</div>}
      {result && <section className="panel result-card"><h2>Answer</h2><p>{result.answer}</p><p>{result.grounding}</p>{result.analysis && <><h3>Website analysis</h3><p>{result.analysis.domain}: {result.analysis.classification}, score {result.analysis.risk_score}/100, reputation {result.analysis.reputation.status}</p></>}{result.content && <><h3>Summary ({result.content.provider})</h3><p>{result.content.summary}</p><h3>Topics</h3><div className="chips">{result.content.topics.map((topic: string) => <span key={topic}>{topic}</span>)}</div><h3>Keywords</h3><div className="chips">{result.content.keywords.map((word: string) => <span key={word}>{word}</span>)}</div>{result.content.security_warnings.map((warning: string) => <div className="error-panel" key={warning}>{warning}</div>)}</>}<h3>Evidence</h3><ul>{result.evidence.map((item: string) => <li key={item}>{item}</li>)}</ul></section>}
    </Page>
  );
}

function ComparePages() {
  const [first, setFirst] = useState("");
  const [second, setSecond] = useState("");
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState("");
  async function submit(event: FormEvent) {
    event.preventDefault();
    setError("");
    try { setResult(await api("/api/v1/analyze/compare", { method: "POST", body: JSON.stringify({ first_text: first, second_text: second }) })); }
    catch (err) { setError(err instanceof Error ? err.message : "Comparison failed"); }
  }
  return <Page title="Content Research" subtitle="Compare selected webpage text using local, evidence-derived summaries and keywords">
    <section className="panel"><form className="stack-form" onSubmit={submit}><label>First webpage text<textarea value={first} onChange={(event) => setFirst(event.target.value)} rows={6} required /></label><label>Second webpage text<textarea value={second} onChange={(event) => setSecond(event.target.value)} rows={6} required /></label><button className="primary">Compare pages</button></form></section>
    {error && <div className="error-panel">{error}</div>}
    {result && <section className="panel"><h2>Content comparison</h2><p>Keyword overlap: {Math.round(result.keyword_jaccard_similarity * 100)}%</p><h3>Shared keywords</h3><div className="chips">{result.shared_keywords.map((item: string) => <span key={item}>{item}</span>)}</div><h3>First page summary</h3><p>{result.first.summary}</p><h3>Second page summary</h3><p>{result.second.summary}</p><p>Topic differences: {JSON.stringify(result.topic_differences)}</p></section>}
  </Page>;
}

function ThreatIntelligence() {
  const [data, setData] = useState<any>(null);
  const [error, setError] = useState("");
  useEffect(() => { api<any>("/api/v1/intelligence/threats").then(setData).catch((err) => setError(err.message)); }, []);
  return <Page title="Threat Intelligence" subtitle="Confirmed indicators are separate from local suspicious signals">
    {error && <div className="error-panel">{error}</div>}
    {data && <><section className="panel"><h2>Source: {data.source}</h2><p>Confirmed malicious indicators: {data.confirmed_malicious_indicators.length}</p><p>Provider feeds are disabled by default; findings shown here are persisted from analysis-time lookups.</p></section>{data.items.length ? <section className="panel"><pre className="data-view">{JSON.stringify(data.items, null, 2)}</pre></section> : <Empty label="No suspicious assessments recorded" />}</>}
  </Page>;
}

function ModelPerformance() {
  const [data, setData] = useState<any>(null);
  const [independent, setIndependent] = useState<any>(null);
  const [error, setError] = useState("");
  const [feedbackUrl, setFeedbackUrl] = useState("");
  const [actualLabel, setActualLabel] = useState("0");
  const [feedbackStatus, setFeedbackStatus] = useState("");
  useEffect(() => {
    api<any>("/api/v1/models/performance").then(setData).catch((err) => setError(err.message));
    api<any>("/api/v1/models/independent-validation").then(setIndependent).catch((err) => setError(err.message));
  }, []);
  async function submitFeedback(event: FormEvent) {
    event.preventDefault();
    setError("");
    setFeedbackStatus("");
    try {
      const result = await api<any>("/api/v1/models/feedback", {
        method: "POST",
        body: JSON.stringify({ url: feedbackUrl, actual_label: Number(actualLabel) }),
      });
      setFeedbackStatus(`Recorded ${result.reported_outcome}; this user report is unverified.`);
      setData(await api("/api/v1/models/performance"));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not record model feedback");
    }
  }
  return <Page title="Model Performance" subtitle="Evaluation reports are loaded from configured, versioned model artifacts">
    {error && <div className="error-panel">{error}</div>}
    {data?.status === "not_trained" && <section className="panel"><p>{data.message}</p><p>No accuracy or performance claim is available.</p></section>}
    {data?.evaluation && <section className="panel"><h2>{data.version}</h2><p>Dataset provenance: {JSON.stringify(data.dataset)}</p><p>Precision {data.evaluation.precision.toFixed(3)} · Recall {data.evaluation.recall.toFixed(3)} · F1 {data.evaluation.f1.toFixed(3)} · ROC-AUC {data.evaluation.roc_auc?.toFixed(3) ?? "unavailable"} · Brier {data.evaluation.brier_score.toFixed(3)}</p><pre className="data-view">{JSON.stringify(data.evaluation.confusion_matrix, null, 2)}</pre><h3>User-reported feedback (unverified)</h3><pre className="data-view">{JSON.stringify(data.feedback_tracking, null, 2)}</pre><form className="stack-form" onSubmit={submitFeedback}><label>URL<input value={feedbackUrl} onChange={(event) => setFeedbackUrl(event.target.value)} required /></label><label>Reported actual label<select value={actualLabel} onChange={(event) => setActualLabel(event.target.value)}><option value="0">Not malicious</option><option value="1">Malicious</option></select></label><button className="primary">Report model outcome</button></form>{feedbackStatus && <p className="muted">{feedbackStatus}</p>}</section>}
    {independent && <section className="panel"><h2>Independent validation status</h2><p>Dataset: {independent.dataset.name} · License: {independent.dataset.license}</p><p>{independent.evaluation.reason}</p><h3>Feature compatibility</h3><pre className="data-view">{JSON.stringify(independent.feature_compatibility, null, 2)}</pre></section>}
  </Page>;
}

function IntelligenceTrends() {
  const [data, setData] = useState<any>(null);
  const [error, setError] = useState("");
  useEffect(() => { api<any>("/api/v1/analytics/intelligence-trends").then(setData).catch((err) => setError(err.message)); }, []);
  return <Page title="Intelligence Trends" subtitle="Daily counts from persisted user-scoped risk assessments">
    {error && <div className="error-panel">{error}</div>}
    {data && <section className="panel"><p>Source: {data.source}</p>{data.items.length ? <pre className="data-view">{JSON.stringify(data.items, null, 2)}</pre> : <Empty label="No assessments in this time window" />}</section>}
  </Page>;
}

function Privacy() {
  const [retention, setRetention] = useState(90);
  const [autonomous, setAutonomous] = useState(false);
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  useEffect(() => {
    api<{ retention_days: number; autonomous_enabled: boolean }>("/api/v1/privacy")
      .then((data) => { setRetention(data.retention_days); setAutonomous(data.autonomous_enabled); })
      .catch((err) => setError(err.message));
  }, []);
  async function save() {
    setError("");
    setStatus("");
    try {
      await api("/api/v1/privacy", { method: "PATCH", body: JSON.stringify({ retention_days: retention, autonomous_enabled: autonomous }) });
      setStatus("Privacy settings saved.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save settings");
    }
  }
  return <Page title="Privacy Controls" subtitle="Manage local collection and retention"><section className="panel stack-form"><label><span>Event retention (days)</span><input type="range" min="7" max="365" value={retention} onChange={(e) => setRetention(Number(e.target.value))} /><strong>{retention}</strong></label><label><input type="checkbox" checked={autonomous} onChange={(e) => setAutonomous(e.target.checked)} /> Enable explicitly permitted autonomous notifications</label>{error && <div className="error-panel">{error}</div>}{status && <p className="muted">{status}</p>}<button className="primary" onClick={save}>Save privacy settings</button><p className="muted">Browser extension collection remains opt-in. Passwords and private messages are excluded by design.</p></section></Page>;
}

export default function App() {
  const [authenticated, setAuthenticated] = useState(Boolean(getToken()));
  const navigate = useNavigate();
  function logout() { localStorage.removeItem("nexus_token"); setAuthenticated(false); navigate("/"); }
  if (!authenticated) return <Login onLogin={() => setAuthenticated(true)} />;
  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand"><div className="brand-mark">N</div><div><strong>NEXUS</strong><span>INTELLIGENCE</span></div></div>
        <nav>{navItems.map(([label, path]) => <NavLink key={path} to={path} end={path === "/"}>{label}</NavLink>)}</nav>
        <button className="logout" onClick={logout}>Sign out</button>
      </aside>
      <Routes>
        <Route path="/" element={<Overview />} />
        <Route path="/monitor" element={<DataPage title="Live Browser Monitor" path="/api/v1/history" empty="No browser events have been received" />} />
        <Route path="/security" element={<WebsiteIntelligence />} />
        <Route path="/websites" element={<WebsiteIntelligence />} />
        <Route path="/assistant" element={<Assistant />} />
        <Route path="/research" element={<ComparePages />} />
        <Route path="/activity" element={<DataPage title="Activity History" path="/api/v1/audit" empty="No audited activity" />} />
        <Route path="/threats" element={<ThreatIntelligence />} />
        <Route path="/models" element={<ModelPerformance />} />
        <Route path="/risk-history" element={<DataPage title="Historical Risk Assessments" path="/api/v1/intelligence/history/recent" empty="No risk assessments have been saved" />} />
        <Route path="/reputation" element={<DomainReputation />} />
        <Route path="/trends" element={<IntelligenceTrends />} />
        <Route path="/automation" element={<Page title="Autonomous Automation" subtitle="Limited autonomy policy"><section className="panel"><h2>Emergency status: disabled by default</h2><p className="muted">All shell, browser-script, database-modification, and financial actions are prohibited.</p></section></Page>} />
        <Route path="/notifications" element={<DataPage title="Notifications" path="/api/v1/notifications" empty="No notifications" />} />
        <Route path="/devices" element={<DataPage title="Device Management" path="/api/v1/devices" empty="No registered devices" />} />
        <Route path="/privacy" element={<Privacy />} />
        <Route path="/settings" element={<Privacy />} />
      </Routes>
    </div>
  );
}
