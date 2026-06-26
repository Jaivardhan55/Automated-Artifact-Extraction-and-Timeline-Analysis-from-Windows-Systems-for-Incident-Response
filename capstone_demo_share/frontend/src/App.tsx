import { useCallback, useEffect, useMemo, useState } from "react"
import { api, openEventStream } from "./api"
import type {
  AnalyticsSummaryPayload,
  IncidentCluster,
  InvestigationReport,
  MLDatasetPayload,
  MLPredictPayload,
  MLStatusPayload,
  MLTrainPayload,
  OverviewPayload,
  PipelineStatus,
  ScoreContribution,
  TimelineEvent,
  TimelinePage,
  UsbDemoFilesPayload,
  UsbStatusPayload
} from "./types"

type Tab = "Overview" | "SOC Analytics" | "Live Timeline" | "Suspicious Events" | "Incident Clusters" | "AI Report" | "USB Monitor" | "ML Ops" | "Pipeline Status"
type ThemeMode = "dark" | "light"

const tabs: Tab[] = ["Overview", "SOC Analytics", "Live Timeline", "Suspicious Events", "Incident Clusters", "AI Report", "USB Monitor", "ML Ops", "Pipeline Status"]

export default function App() {
  const [tab, setTab] = useState<Tab>("Overview")
  const [theme, setTheme] = useState<ThemeMode>("dark")
  const [overview, setOverview] = useState<OverviewPayload | null>(null)
  const [analytics, setAnalytics] = useState<AnalyticsSummaryPayload | null>(null)
  const [timeline, setTimeline] = useState<TimelinePage | null>(null)
  const [suspicious, setSuspicious] = useState<TimelineEvent[]>([])
  const [clusters, setClusters] = useState<IncidentCluster[]>([])
  const [report, setReport] = useState<InvestigationReport | null>(null)
  const [pipeline, setPipeline] = useState<PipelineStatus | null>(null)
  const [mlStatus, setMlStatus] = useState<MLStatusPayload | null>(null)
  const [mlDataset, setMlDataset] = useState<MLDatasetPayload | null>(null)
  const [mlPredictions, setMlPredictions] = useState<MLPredictPayload | null>(null)
  const [usbStatus, setUsbStatus] = useState<UsbStatusPayload | null>(null)
  const [usbDemoFiles, setUsbDemoFiles] = useState<UsbDemoFilesPayload | null>(null)
  const [selectedEvent, setSelectedEvent] = useState<TimelineEvent | null>(null)
  const [query, setQuery] = useState("")
  const [minScore, setMinScore] = useState(0)
  const [analyticsQuery, setAnalyticsQuery] = useState("")
  const [analyticsMinScore, setAnalyticsMinScore] = useState(0)
  const [analyticsArtifactType, setAnalyticsArtifactType] = useState("")
  const [analyticsSeverity, setAnalyticsSeverity] = useState("")
  const [analyticsHost, setAnalyticsHost] = useState("")
  const [analyticsUser, setAnalyticsUser] = useState("")
  const [pathInput, setPathInput] = useState("")
  const [busy, setBusy] = useState(false)
  const [reportBusy, setReportBusy] = useState(false)
  const [usbBusy, setUsbBusy] = useState(false)
  const [mlBusy, setMlBusy] = useState(false)
  const [reportProgress, setReportProgress] = useState(0)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    const stored = window.localStorage.getItem("dfir-theme")
    if (stored === "light" || stored === "dark") {
      setTheme(stored)
    }
  }, [])

  useEffect(() => {
    document.documentElement.dataset.theme = theme
    window.localStorage.setItem("dfir-theme", theme)
  }, [theme])

  const refreshAll = useCallback(async () => {
    const [overviewPayload, analyticsPayload, timelinePayload, suspiciousPayload, clusterPayload, reportPayload, statusPayload, mlStatusPayload, usbPayload, usbDemoPayload] = await Promise.all([
      api.getOverview(),
      api.getAnalyticsSummary({
        artifactType: analyticsArtifactType || undefined,
        severity: analyticsSeverity || undefined,
        host: analyticsHost || undefined,
        user: analyticsUser || undefined,
        minScore: analyticsMinScore || undefined,
        query: analyticsQuery || undefined,
      }),
      api.getTimeline(1, minScore, query),
      api.getSuspicious(),
      api.getClusters(),
      api.getLatestReport(),
      api.getPipelineStatus(),
      api.getMlStatus(),
      api.getUsbStatus(),
      api.getUsbDemoFiles()
    ])
    setOverview(overviewPayload)
    setAnalytics(analyticsPayload)
    setTimeline(timelinePayload)
    setSuspicious(suspiciousPayload)
    setClusters(clusterPayload)
    setReport(reportPayload)
    setPipeline(statusPayload)
    setMlStatus(mlStatusPayload)
    setUsbStatus(usbPayload)
    setUsbDemoFiles(usbDemoPayload)
    setSelectedEvent((current) => {
      if (!current) {
        return suspiciousPayload[0] ?? timelinePayload.items[0] ?? null
      }
      return suspiciousPayload.find((event) => event.event_id === current.event_id)
        ?? timelinePayload.items.find((event) => event.event_id === current.event_id)
        ?? current
    })
  }, [analyticsArtifactType, analyticsHost, analyticsMinScore, analyticsQuery, analyticsSeverity, analyticsUser, minScore, query])

  useEffect(() => {
    refreshAll().catch((err) => setError(String(err)))
  }, [refreshAll])

  useEffect(() => {
    const source = openEventStream(() => refreshAll().catch((err) => setError(String(err))))
    const interval = window.setInterval(() => refreshAll().catch((err) => setError(String(err))), 5000)
    return () => {
      source.close()
      window.clearInterval(interval)
    }
  }, [refreshAll])

  useEffect(() => {
    if (!reportBusy) return
    setReportProgress(8)
    const timer = window.setInterval(() => {
      setReportProgress((current) => {
        if (current >= 95) return current
        const step = Math.max(1, Math.round((95 - current) * 0.12))
        return Math.min(95, current + step)
      })
    }, 500)
    return () => window.clearInterval(timer)
  }, [reportBusy])

  const runAction = async (action: () => Promise<unknown>) => {
    setBusy(true)
    setError(null)
    try {
      await action()
      await refreshAll()
    } catch (err) {
      setError(String(err))
    } finally {
      setBusy(false)
    }
  }

  const runMlAction = async (action: () => Promise<MLDatasetPayload | MLTrainPayload | MLPredictPayload>) => {
    setMlBusy(true)
    setError(null)
    try {
      const payload = await action()
      if ("predictions" in payload) {
        setMlPredictions(payload)
      } else if ("model_path" in payload) {
        setMlStatus(await api.getMlStatus())
      } else {
        setMlDataset(payload)
      }
      await refreshAll()
    } catch (err) {
      setError(String(err))
    } finally {
      setMlBusy(false)
    }
  }

  const runReportGeneration = async () => {
    setReportBusy(true)
    setError(null)
    try {
      const generated = await api.generateReport()
      setReport(generated)
      setReportProgress(100)
      await refreshAll()
    } catch (err) {
      setError(String(err))
    } finally {
      window.setTimeout(() => {
        setReportBusy(false)
        setReportProgress(0)
      }, 600)
    }
  }

  const artifactBreakdown = useMemo(() => Object.entries(overview?.artifact_counts ?? {}), [overview])
  const mlMetrics = useMemo(() => Object.entries(mlStatus?.metrics ?? {}), [mlStatus])
  const severityBreakdown = useMemo(() => Object.entries(analytics?.severity_counts ?? {}), [analytics])
  const scoreBands = useMemo(() => Object.entries(analytics?.score_bands ?? {}), [analytics])
  const analyticsArtifactOptions = useMemo(() => Object.keys(analytics?.artifact_counts ?? {}).sort(), [analytics])
  const analyticsHostOptions = useMemo(() => (analytics?.top_hosts ?? []).map((item) => item.label), [analytics])
  const analyticsUserOptions = useMemo(() => (analytics?.top_users ?? []).map((item) => item.label), [analytics])
  const usbSelectedEvent = selectedEvent?.parser_name === "usb_monitor"
    ? selectedEvent
    : usbStatus?.recent_events?.[0] ?? null
  const usbMounted = Boolean(usbStatus?.mounted_drives?.length)
  const usbHasPendingSession = Boolean(usbStatus?.pending_sessions)
  const usbReconstructDisabled = usbBusy || usbMounted || !usbHasPendingSession
  const isLight = theme === "light"
  const shellClass = isLight
    ? "min-h-screen bg-[radial-gradient(circle_at_top_right,_rgba(14,165,233,0.12),_transparent_24%),linear-gradient(180deg,#f8fafc_0%,#e2e8f0_52%,#cbd5e1_100%)] text-slate-900"
    : "min-h-screen bg-[radial-gradient(circle_at_top_right,_rgba(56,189,248,0.08),_transparent_24%),linear-gradient(180deg,#020617_0%,#020617_40%,#0f172a_100%)] text-slate-100"
  const headerClass = isLight
    ? "border-b border-slate-200/90 bg-white/85 px-6 py-5 backdrop-blur-xl"
    : "border-b border-slate-800/70 bg-slate-950/80 px-6 py-5 backdrop-blur-xl"
  const panelClass = isLight
    ? "rounded-2xl border border-slate-200 bg-white/92 p-5 shadow-[0_18px_40px_rgba(148,163,184,0.18)]"
    : "rounded-2xl border border-slate-800 bg-panel/70 p-5"
  const titleClass = isLight ? "text-slate-950" : "text-white"
  const mutedTextClass = isLight ? "text-slate-600" : "text-slate-400"
  const subtleTextClass = isLight ? "text-slate-500" : "text-slate-500"
  const eyebrowClass = isLight ? "text-sky-700" : "text-sky-300"
  const secondaryButtonClass = isLight
    ? "rounded-xl border border-slate-300 bg-white px-4 py-2 text-sm font-semibold text-slate-800 transition hover:bg-slate-100 disabled:opacity-50"
    : "rounded-xl border border-slate-700 bg-slate-900/60 px-4 py-2 text-sm font-semibold text-slate-100 transition hover:bg-slate-800/70 disabled:opacity-50"
  const primaryButtonClass = isLight
    ? "rounded-xl bg-sky-600 px-4 py-2 text-sm font-semibold text-white shadow-[0_12px_24px_rgba(2,132,199,0.22)] transition hover:bg-sky-500 disabled:opacity-50"
    : "rounded-xl bg-neon px-4 py-2 text-sm font-semibold text-slate-950 transition hover:brightness-110 disabled:opacity-50"
  const tabActiveClass = isLight
    ? "bg-sky-600 text-white shadow-[0_10px_30px_rgba(14,165,233,0.18)]"
    : "bg-neon text-slate-950 shadow-[0_10px_30px_rgba(56,189,248,0.18)]"
  const tabInactiveClass = isLight
    ? "border border-slate-300 bg-white/80 text-slate-700 hover:bg-slate-100"
    : "border border-slate-800 bg-slate-900/40 text-slate-300 hover:bg-slate-800/70"
  const inputClass = isLight
    ? "rounded-xl border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 outline-none placeholder:text-slate-400"
    : "rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-slate-100 outline-none"

  const runUsbReconstruction = async () => {
    setUsbBusy(true)
    setError(null)
    try {
      const payload = await api.reconstructUsb()
      setReport(payload.report)
      setUsbStatus(payload.status)
      setSelectedEvent(payload.status.recent_events[0] ?? null)
      await refreshAll()
      setTab("AI Report")
    } catch (err) {
      setError(String(err))
    } finally {
      setUsbBusy(false)
    }
  }

  const resetAnalyticsFilters = () => {
    setAnalyticsQuery("")
    setAnalyticsMinScore(0)
    setAnalyticsArtifactType("")
    setAnalyticsSeverity("")
    setAnalyticsHost("")
    setAnalyticsUser("")
  }

  return (
    <div className={`${shellClass} font-sans`}>
      <header className={headerClass}>
        <div className="mx-auto flex max-w-7xl flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <p className={`text-xs font-semibold uppercase tracking-[0.24em] ${eyebrowClass}`}>Windows DFIR Operations Console</p>
            <h1 className={`mt-2 text-[1.95rem] font-semibold tracking-[-0.04em] ${titleClass}`}>Unified Timeline, USB Reconstruction, and RAG Reporting</h1>
            <p className={`mt-2 max-w-3xl text-[1rem] leading-7 ${mutedTextClass}`}>
              Ingest real Windows artifacts, score suspicious behavior with transparent reasons, reconstruct incident chains, and generate cited analyst reports.
            </p>
          </div>
          <div className="flex flex-wrap items-center justify-end gap-2">
            <button
              onClick={() => setTheme(isLight ? "dark" : "light")}
              className={secondaryButtonClass}
            >
              {isLight ? "☾ Dark Mode" : "☀ Light Mode"}
            </button>
            {tabs.map((item) => (
              <button
                key={item}
                onClick={() => setTab(item)}
                className={`rounded-full px-4 py-2.5 text-[0.82rem] font-semibold tracking-[-0.01em] transition ${
                  tab === item
                    ? tabActiveClass
                    : tabInactiveClass
                }`}
              >
                {item}
              </button>
            ))}
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-6 py-8">
        {error && (
          <div className={`mb-4 rounded-2xl border p-4 text-sm leading-6 ${isLight ? "border-red-300 bg-red-50 text-red-700" : "border-red-900/70 bg-red-950/30 text-red-200"}`}>
            {error}
          </div>
        )}

        {tab === "Overview" && (
          <section className="grid gap-4 lg:grid-cols-4">
            <MetricCard label="Total Events" value={overview?.total_events ?? 0} isLight={isLight} />
            <MetricCard label="Suspicious Events" value={overview?.suspicious_events ?? 0} isLight={isLight} />
            <MetricCard label="Clusters" value={overview?.cluster_count ?? 0} isLight={isLight} />
            <MetricCard label="Pipeline State" value={pipeline?.state ?? "loading"} isLight={isLight} />

            <div className={`lg:col-span-2 ${panelClass}`}>
              <h2 className={`text-[1.15rem] font-semibold tracking-[-0.03em] ${titleClass}`}>Artifact Breakdown</h2>
              <div className="mt-4 space-y-3">
                {artifactBreakdown.map(([name, count]) => (
                  <div key={name} className={`flex items-center justify-between rounded-xl px-4 py-3 text-sm ${isLight ? "bg-slate-50 text-slate-800" : "bg-slate-900/50"}`}>
                    <span className={`uppercase tracking-wide ${isLight ? "text-slate-600" : "text-slate-300"}`}>{name}</span>
                    <span className="font-semibold text-neon">{count}</span>
                  </div>
                ))}
                {!artifactBreakdown.length && <p className={`text-sm ${mutedTextClass}`}>No artifacts ingested yet.</p>}
              </div>
            </div>

            <div className={`lg:col-span-2 ${panelClass}`}>
              <h2 className={`text-[1.15rem] font-semibold tracking-[-0.03em] ${titleClass}`}>Recent Events</h2>
              <EventList events={overview?.recent_events ?? []} onSelect={setSelectedEvent} selected={selectedEvent?.event_id ?? null} isLight={isLight} />
            </div>

            <div className={`lg:col-span-4 ${panelClass}`}>
              <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
                <div>
                  <h2 className={`text-[1.15rem] font-semibold tracking-[-0.03em] ${titleClass}`}>Optional ML Layer</h2>
                  <p className={`mt-2 max-w-3xl text-sm leading-6 ${mutedTextClass}`}>
                    Heuristic scoring remains primary. When a trained logistic regression model is available, it adds a bounded adjustment
                    and exposes per-event feature contributions. Dataset generation now creates a larger, more varied synthetic forensic corpus by default.
                  </p>
                  <p className="mt-2 text-xs uppercase tracking-[0.18em] text-cyan-300/80">
                    Evaluation metrics below are hold-out synthetic benchmark results, not live-case ground truth.
                  </p>
                </div>
                <div className="flex gap-2">
                  <button
                    disabled={mlBusy}
                    onClick={() => runMlAction(() => api.generateMlDataset(1337, 120, 180, 100))}
                    className={secondaryButtonClass}
                  >
                    Generate 100MB Dataset
                  </button>
                  <button
                    disabled={mlBusy}
                    onClick={() => runMlAction(() => api.generateMlDataset(1337, 120, 180, 500))}
                    className={secondaryButtonClass}
                  >
                    Generate 500MB Dataset
                  </button>
                  <button
                    disabled={mlBusy}
                    onClick={() => runMlAction(() => api.trainMlModel(mlDataset?.dataset_path))}
                    className={primaryButtonClass}
                  >
                    {mlStatus?.status === "trained" ? "Retrain Model" : "Train Model"}
                  </button>
                </div>
              </div>
              <div className="mt-5 grid gap-4 lg:grid-cols-4">
                <MetricCard label="ML Status" value={mlStatus?.status ?? "not_trained"} isLight={isLight} />
                <MetricCard label="Algorithm" value={mlStatus?.algorithm ?? "logistic_regression"} isLight={isLight} />
                <MetricCard label="Test Accuracy" value={formatMetric(mlStatus?.metrics?.accuracy)} isLight={isLight} />
                <MetricCard label="Recall" value={formatMetric(mlStatus?.metrics?.recall)} isLight={isLight} />
              </div>
            </div>
          </section>
        )}

        {tab === "SOC Analytics" && (
          <section className="space-y-4">
            <div className={panelClass}>
              <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
                <div>
                  <h2 className={`text-[1.15rem] font-semibold tracking-[-0.03em] ${titleClass}`}>Analytics Filters</h2>
                  <p className={`mt-2 text-sm leading-6 ${mutedTextClass}`}>Slice the SOC overview by entity, event type, severity, search text, and minimum score.</p>
                </div>
                <button onClick={resetAnalyticsFilters} className={secondaryButtonClass}>
                  Reset Filters
                </button>
              </div>
              <div className="mt-5 grid gap-3 md:grid-cols-2 xl:grid-cols-6">
                <input
                  value={analyticsQuery}
                  onChange={(event) => setAnalyticsQuery(event.target.value)}
                  placeholder="Search action/target/process"
                  className={inputClass}
                />
                <input
                  value={analyticsHost}
                  onChange={(event) => setAnalyticsHost(event.target.value)}
                  placeholder="Host"
                  list="analytics-hosts"
                  className={inputClass}
                />
                <input
                  value={analyticsUser}
                  onChange={(event) => setAnalyticsUser(event.target.value)}
                  placeholder="User"
                  list="analytics-users"
                  className={inputClass}
                />
                <select value={analyticsArtifactType} onChange={(event) => setAnalyticsArtifactType(event.target.value)} className={inputClass}>
                  <option value="">All Artifacts</option>
                  {analyticsArtifactOptions.map((item) => (
                    <option key={item} value={item}>{item}</option>
                  ))}
                </select>
                <select value={analyticsSeverity} onChange={(event) => setAnalyticsSeverity(event.target.value)} className={inputClass}>
                  <option value="">All Severities</option>
                  <option value="low">low</option>
                  <option value="medium">medium</option>
                  <option value="high">high</option>
                  <option value="critical">critical</option>
                </select>
                <input
                  type="number"
                  min={0}
                  max={100}
                  value={analyticsMinScore}
                  onChange={(event) => setAnalyticsMinScore(Number(event.target.value))}
                  placeholder="Min score"
                  className={inputClass}
                />
              </div>
              <datalist id="analytics-hosts">
                {analyticsHostOptions.map((item) => <option key={item} value={item} />)}
              </datalist>
              <datalist id="analytics-users">
                {analyticsUserOptions.map((item) => <option key={item} value={item} />)}
              </datalist>
            </div>

            <div className="grid gap-4 lg:grid-cols-5">
              <MetricCard label="Events" value={analytics?.total_events ?? 0} isLight={isLight} />
              <MetricCard label="Suspicious" value={analytics?.suspicious_events ?? 0} isLight={isLight} />
              <MetricCard label="Clusters" value={analytics?.cluster_count ?? 0} isLight={isLight} />
              <MetricCard label="Hosts" value={analytics?.unique_hosts ?? 0} isLight={isLight} />
              <MetricCard label="Users" value={analytics?.unique_users ?? 0} isLight={isLight} />
            </div>

            <div className={panelClass}>
              <h2 className={`text-[1.2rem] font-semibold tracking-[-0.03em] ${titleClass}`}>Activity Timeline</h2>
              <p className={`mt-2 text-[0.96rem] leading-7 ${mutedTextClass}`}>Recent event volume buckets to mimic the kind of high-level flow you would expect in a SIEM operations console.</p>
              <TimelineBars items={analytics?.timeline_activity ?? []} isLight={isLight} />
            </div>

            <div className={panelClass}>
              <div className="flex items-center justify-between">
                <div>
                  <h2 className={`text-[1.2rem] font-semibold tracking-[-0.03em] ${titleClass}`}>Threat Posture</h2>
                  <p className={`mt-2 text-[0.96rem] leading-7 ${mutedTextClass}`}>A SIEM-style view of severity, score distribution, and event concentration across the current case database.</p>
                </div>
              </div>
              <div className="mt-5 grid gap-5 lg:grid-cols-2">
                <BarPanel title="Severity Distribution" items={severityBreakdown.map(([label, count]) => ({ label, count }))} isLight={isLight} />
                <BarPanel title="Score Bands" items={scoreBands.map(([label, count]) => ({ label, count }))} isLight={isLight} />
              </div>
            </div>

            <div className="grid gap-4 lg:grid-cols-3">
              <div className={panelClass}>
                <h3 className={`text-sm font-semibold uppercase tracking-[0.18em] ${mutedTextClass}`}>Top Processes</h3>
                <BarPanel title="" items={analytics?.top_processes ?? []} compact isLight={isLight} />
              </div>
              <div className={panelClass}>
                <h3 className={`text-sm font-semibold uppercase tracking-[0.18em] ${mutedTextClass}`}>Top Hosts</h3>
                <BarPanel title="" items={analytics?.top_hosts ?? []} compact isLight={isLight} />
              </div>
              <div className={panelClass}>
                <h3 className={`text-sm font-semibold uppercase tracking-[0.18em] ${mutedTextClass}`}>Top Users</h3>
                <BarPanel title="" items={analytics?.top_users ?? []} compact isLight={isLight} />
              </div>
            </div>

            <div className={panelClass}>
              <div className="flex items-center justify-between">
                <div>
                  <h2 className={`text-[1.2rem] font-semibold tracking-[-0.03em] ${titleClass}`}>Hot Incident Chains</h2>
                  <p className={`mt-2 text-[0.96rem] leading-7 ${mutedTextClass}`}>Highest-scoring clusters, ordered for triage the way an analyst would inspect them in a SIEM dashboard.</p>
                </div>
                <button
                  disabled={busy}
                  onClick={() => runAction(api.rebuildClusters)}
                  className={primaryButtonClass}
                >
                  Refresh Cluster Graph
                </button>
              </div>
              <div className="mt-4 grid gap-3 lg:grid-cols-2">
                {(analytics?.clusters ?? []).map((cluster) => (
                  <div key={cluster.cluster_id} className={`rounded-xl border p-4 ${isLight ? "border-slate-200 bg-slate-50" : "border-slate-800 bg-slate-950/40"}`}>
                    <div className="flex items-center justify-between gap-3">
                      <h3 className={`font-semibold ${titleClass}`}>{cluster.label}</h3>
                      <span className="rounded-full bg-red-500/15 px-3 py-1 text-xs font-bold text-red-200">{cluster.score.toFixed(1)}</span>
                    </div>
                    <p className={`mt-2 text-sm leading-6 ${isLight ? "text-slate-700" : "text-slate-300"}`}>{cluster.summary}</p>
                    <p className={`mt-3 text-xs uppercase tracking-[0.18em] ${subtleTextClass}`}>Events {cluster.event_count} | Cluster {cluster.cluster_id}</p>
                  </div>
                ))}
                {!analytics?.clusters?.length && <p className={`text-sm ${mutedTextClass}`}>No clusters available yet.</p>}
              </div>
            </div>
          </section>
        )}

        {tab === "Live Timeline" && (
          <section className="grid gap-4 lg:grid-cols-[2fr,1fr]">
            <div className={panelClass}>
              <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
                <h2 className={`text-[1.15rem] font-semibold tracking-[-0.03em] ${titleClass}`}>Global K-way Timeline</h2>
                <div className="flex gap-2">
                  <input
                    value={query}
                    onChange={(event) => setQuery(event.target.value)}
                    placeholder="Search process/action/target"
                    className={`w-64 ${inputClass}`}
                  />
                  <input
                    type="number"
                    value={minScore}
                    onChange={(event) => setMinScore(Number(event.target.value))}
                    min={0}
                    max={100}
                    className={`w-24 ${inputClass}`}
                  />
                </div>
              </div>
              <EventTable events={timeline?.items ?? []} onSelect={setSelectedEvent} selected={selectedEvent?.event_id ?? null} isLight={isLight} />
              <p className={`mt-3 text-xs ${subtleTextClass}`}>Showing {timeline?.items.length ?? 0} of {timeline?.total ?? 0} merged events.</p>
            </div>
            <EventDetail event={selectedEvent} isLight={isLight} />
          </section>
        )}

        {tab === "Suspicious Events" && (
          <section className="grid gap-4 lg:grid-cols-[2fr,1fr]">
            <div className={panelClass}>
              <h2 className={`text-[1.15rem] font-semibold tracking-[-0.03em] ${titleClass}`}>Explainable Suspicious Event Ranking</h2>
              <EventTable events={suspicious} onSelect={setSelectedEvent} selected={selectedEvent?.event_id ?? null} isLight={isLight} />
            </div>
            <EventDetail event={selectedEvent} isLight={isLight} />
          </section>
        )}

        {tab === "Incident Clusters" && (
          <section className="space-y-4">
            <div className="flex items-center justify-between">
              <h2 className={`text-[1.15rem] font-semibold tracking-[-0.03em] ${titleClass}`}>Incident Chains</h2>
              <button
                disabled={busy}
                onClick={() => runAction(api.rebuildClusters)}
                className={primaryButtonClass}
              >
                Rebuild Clusters
              </button>
            </div>
            <div className="grid gap-4 lg:grid-cols-2">
              {clusters.map((cluster) => (
                <div key={cluster.cluster_id} className={panelClass}>
                  <div className="flex items-center justify-between">
                    <h3 className={`font-semibold ${titleClass}`}>{cluster.label}</h3>
                    <span className="rounded-full bg-amber-500/20 px-3 py-1 text-xs font-bold text-amber-200">{cluster.score.toFixed(1)}</span>
                  </div>
                  <p className={`mt-2 text-sm ${isLight ? "text-slate-700" : "text-slate-300"}`}>{cluster.summary}</p>
                  <EventList events={cluster.events.slice(0, 10)} onSelect={setSelectedEvent} selected={selectedEvent?.event_id ?? null} isLight={isLight} />
                </div>
              ))}
            </div>
          </section>
        )}

        {tab === "AI Report" && (
          <section className={panelClass}>
            <div className="flex items-center justify-between">
              <h2 className={`text-[1.15rem] font-semibold tracking-[-0.03em] ${titleClass}`}>Investigation Report</h2>
              <button
                disabled={reportBusy}
                onClick={runReportGeneration}
                className={primaryButtonClass}
              >
                {reportBusy ? "Generating..." : "Generate Report"}
              </button>
            </div>
            <p className={`mt-2 text-xs font-medium uppercase tracking-[0.2em] ${subtleTextClass}`}>
              Source: {report?.generated_by ?? "not generated"} {report?.created_at ? `| ${report.created_at}` : ""}
            </p>
            {reportBusy && (
              <div className={`mt-4 rounded-xl border p-4 ${isLight ? "border-slate-200 bg-slate-50" : "border-slate-800 bg-slate-950/40"}`}>
                <div className={`flex items-center justify-between text-xs uppercase tracking-[0.2em] ${mutedTextClass}`}>
                  <span>Generating report</span>
                  <span>{reportProgress}%</span>
                </div>
                <div className={`mt-3 h-3 overflow-hidden rounded-full ${isLight ? "bg-slate-200" : "bg-slate-800"}`}>
                  <div
                    className="h-full rounded-full bg-neon transition-all duration-500"
                    style={{ width: `${reportProgress}%` }}
                  />
                </div>
                <p className={`mt-3 text-sm ${isLight ? "text-slate-700" : "text-slate-300"}`}>
                  RAG retrieval is selecting relevant forensic events and cluster context, then Gemini/fallback reporting is generating a cited investigation summary.
                </p>
              </div>
            )}
            <ReportDocument markdown={report?.content_markdown ?? ""} isLight={isLight} />
          </section>
        )}

        {tab === "USB Monitor" && (
          <section className="grid gap-4 lg:grid-cols-[1.15fr,0.85fr]">
            <div className="space-y-4">
              <div className={panelClass}>
                <div className="flex items-center justify-between gap-3">
                  <div>
                    <h2 className={`text-[1.15rem] font-semibold tracking-[-0.03em] ${titleClass}`}>Real-Time USB Detection</h2>
                    <p className={`mt-1 text-sm ${mutedTextClass}`}>
                      USB activity is buffered during the live session and only reconstructed after you unplug the drive and click the button.
                    </p>
                  </div>
                  <button
                    disabled={usbReconstructDisabled}
                    onClick={runUsbReconstruction}
                    className={primaryButtonClass}
                  >
                    {usbBusy
                      ? "Reconstructing..."
                      : usbMounted
                        ? "Unplug USB First"
                        : !usbHasPendingSession
                          ? "Run USB Demo First"
                        : "Reconstruct Device Activity"}
                  </button>
                </div>
              </div>

              <div className={panelClass}>
                <h3 className={`text-sm font-semibold uppercase tracking-[0.18em] ${mutedTextClass}`}>Attached USB Devices</h3>
                <div className="mt-4 space-y-3">
                  {(usbStatus?.mounted_drives ?? []).map((drive) => (
                    <div key={drive.drive_letter} className={`rounded-xl border p-4 ${isLight ? "border-slate-200 bg-slate-50" : "border-slate-800 bg-slate-950/30"}`}>
                      <div className="flex items-center justify-between">
                        <p className={`text-lg font-semibold ${titleClass}`}>{drive.drive_letter}</p>
                        <span className="rounded-full bg-emerald-500/15 px-3 py-1 text-xs font-bold text-emerald-200">Mounted</span>
                      </div>
                      <p className={`mt-2 text-sm ${isLight ? "text-slate-700" : "text-slate-300"}`}>{drive.volume_name || "Removable Drive"}</p>
                      <p className={`mt-1 text-xs ${subtleTextClass}`}>
                        {drive.file_system || "Unknown FS"} | {(drive.free_space / 1_073_741_824).toFixed(2)} GB free
                      </p>
                    </div>
                  ))}
                  {!usbStatus?.mounted_drives?.length && (
                    <div className={`rounded-xl border p-4 text-sm ${isLight ? "border-slate-200 bg-slate-50 text-slate-600" : "border-slate-800 bg-slate-950/30 text-slate-400"}`}>
                      No removable USB drive is currently attached.
                    </div>
                  )}
                </div>
              </div>

              <div className={panelClass}>
                <div className="flex items-center justify-between">
                  <h3 className={`text-sm font-semibold uppercase tracking-[0.18em] ${mutedTextClass}`}>Reconstructed USB Events</h3>
                  <span className={`rounded-full px-3 py-1 text-xs ${isLight ? "bg-slate-100 text-slate-700" : "bg-slate-900 text-slate-300"}`}>
                    Buffered sessions: {usbStatus?.pending_sessions ?? 0} | Live buffered events: {usbStatus?.buffered_live_events ?? 0}
                  </span>
                </div>
                <p className={`mt-2 text-xs ${subtleTextClass}`}>
                  Current-session USB telemetry stays hidden while the drive is mounted. This list is populated only after removal and reconstruction.
                </p>
                <EventList events={usbStatus?.recent_events ?? []} onSelect={setSelectedEvent} selected={usbSelectedEvent?.event_id ?? null} isLight={isLight} />
                {!usbStatus?.recent_events?.length && <p className={`mt-4 text-sm ${mutedTextClass}`}>No USB events captured yet.</p>}
              </div>
            </div>

            <div className="space-y-4">
              <EventDetail event={usbSelectedEvent} isLight={isLight} />
              <div className={panelClass}>
                <h3 className={`text-sm font-semibold uppercase tracking-[0.18em] ${mutedTextClass}`}>Safe USB Demo Payloads</h3>
                <p className={`mt-3 text-sm ${isLight ? "text-slate-700" : "text-slate-300"}`}>
                  Copy these benign `.cmd` files to your test pendrive. They only write demo markers, launch Notepad,
                  and optionally create/remove a harmless Run key pointing to Notepad.
                </p>
                <div className={`mt-4 rounded-xl border p-4 ${isLight ? "border-slate-200 bg-slate-50" : "border-slate-800 bg-slate-950/30"}`}>
                  <p className={`text-xs uppercase tracking-[0.18em] ${subtleTextClass}`}>Payload folder</p>
                  <p className="mt-2 break-all text-sm text-neon">{usbDemoFiles?.payload_dir ?? usbStatus?.payload_dir ?? ""}</p>
                </div>
                <div className="mt-4 space-y-2">
                  {(usbDemoFiles?.files ?? []).map((filePath) => (
                    <div key={filePath} className={`rounded-xl px-4 py-3 text-xs break-all ${isLight ? "bg-slate-50 text-slate-700" : "bg-slate-900/50 text-slate-300"}`}>
                      {filePath}
                    </div>
                  ))}
                </div>
                <div className="mt-4 rounded-xl border border-amber-500/20 bg-amber-500/5 p-4 text-sm text-amber-100">
                  If you run `02_usb_registry_persistence.cmd`, execute `05_usb_cleanup_demo.cmd` afterward to remove the benign Run key.
                </div>
              </div>
            </div>
          </section>
        )}

        {tab === "ML Ops" && (
          <section className="grid gap-4 lg:grid-cols-[1.1fr,0.9fr]">
            <div className="space-y-4">
              <div className={panelClass}>
                <div className="flex items-center justify-between gap-3">
                  <div>
                    <h2 className={`text-[1.15rem] font-semibold tracking-[-0.03em] ${titleClass}`}>ML Ranking Controls</h2>
                    <p className={`mt-2 text-sm leading-6 ${mutedTextClass}`}>
                      Generate a safe labeled dataset, train the optional logistic regression model, and inspect per-event ML predictions.
                      Use the 100MB profile for a rich demo corpus, or the 500MB profile when you want an oversized simulation run.
                    </p>
                  </div>
                  <div className="flex gap-2">
                    <button
                      disabled={mlBusy}
                      onClick={() => runMlAction(() => api.generateMlDataset(1337, 120, 180, 100))}
                      className={secondaryButtonClass}
                    >
                      Generate 100MB Dataset
                    </button>
                    <button
                      disabled={mlBusy}
                      onClick={() => runMlAction(() => api.generateMlDataset(1337, 120, 180, 500))}
                      className={secondaryButtonClass}
                    >
                      Generate 500MB Dataset
                    </button>
                    <button
                      disabled={mlBusy}
                      onClick={() => runMlAction(() => api.trainMlModel(mlDataset?.dataset_path))}
                      className={primaryButtonClass}
                    >
                      {mlStatus?.status === "trained" ? "Retrain Model" : "Train Model"}
                    </button>
                    <button
                      disabled={mlBusy}
                      onClick={() => runMlAction(() => api.predictMl(selectedEvent ? [selectedEvent.event_id] : undefined, selectedEvent ? 1 : 25))}
                      className={secondaryButtonClass}
                    >
                      Predict Current Event
                    </button>
                  </div>
                </div>
              </div>

              <div className="grid gap-4 lg:grid-cols-2">
                <div className={panelClass}>
                  <h3 className={`text-sm font-semibold uppercase tracking-[0.18em] ${mutedTextClass}`}>Model Status</h3>
                  <div className="mt-4 grid gap-3 text-sm">
                    <StatusRow label="Status" value={mlStatus?.status ?? "not_trained"} isLight={isLight} />
                    <StatusRow label="Algorithm" value={mlStatus?.algorithm ?? "logistic_regression"} isLight={isLight} />
                    <StatusRow label="Samples" value={mlStatus?.sample_count ?? 0} isLight={isLight} />
                    <StatusRow label="Positive / Negative" value={`${mlStatus?.positive_samples ?? 0} / ${mlStatus?.negative_samples ?? 0}`} isLight={isLight} />
                    <StatusRow label="Trained At" value={mlStatus?.trained_at ?? "never"} isLight={isLight} />
                    <StatusRow label="Dataset Path" value={mlStatus?.dataset_path || mlDataset?.dataset_path || "not generated"} isLight={isLight} />
                  </div>
                </div>

                <div className={panelClass}>
                  <h3 className={`text-sm font-semibold uppercase tracking-[0.18em] ${mutedTextClass}`}>Model Metrics</h3>
                  <div className="mt-4 grid gap-3 text-sm">
                    {mlMetrics.length ? mlMetrics.map(([name, value]) => (
                      <StatusRow key={name} label={name} value={formatMetric(value)} isLight={isLight} />
                    )) : <p className={`text-sm ${mutedTextClass}`}>Train the model to populate hold-out accuracy, precision, recall, and F1.</p>}
                  </div>
                </div>
              </div>

              <div className={panelClass}>
                <h3 className={`text-sm font-semibold uppercase tracking-[0.18em] ${mutedTextClass}`}>Latest Synthetic Dataset</h3>
                {mlDataset ? (
                  <div className="mt-4 grid gap-3 text-sm">
                    <StatusRow label="Path" value={mlDataset.dataset_path} isLight={isLight} />
                    <StatusRow label="Seed" value={mlDataset.seed} isLight={isLight} />
                    <StatusRow label="Records" value={mlDataset.records} isLight={isLight} />
                    <StatusRow label="Suspicious / Normal" value={`${mlDataset.suspicious_records} / ${mlDataset.normal_records}`} isLight={isLight} />
                    <StatusRow label="Dataset Size" value={`${mlDataset.size_mb.toFixed(2)} MB`} isLight={isLight} />
                    <StatusRow label="Target Size" value={mlDataset.target_size_mb ? `${mlDataset.target_size_mb} MB` : "scenario-count mode"} isLight={isLight} />
                    <StatusRow label="Scenario Families" value={Object.keys(mlDataset.scenarios).length} isLight={isLight} />
                  </div>
                ) : (
                  <p className={`mt-4 text-sm ${mutedTextClass}`}>No synthetic dataset generated yet in this session.</p>
                )}
              </div>
            </div>

            <div className="space-y-4">
              <div className={panelClass}>
                <h3 className={`text-sm font-semibold uppercase tracking-[0.18em] ${mutedTextClass}`}>Model Weights</h3>
                <div className="mt-4 space-y-2">
                  {(mlStatus?.coefficients ?? []).slice(0, 12).map((item) => (
                    <div key={item.feature} className={`flex items-center justify-between rounded-xl px-4 py-3 text-sm ${isLight ? "bg-slate-50" : "bg-slate-900/50"}`}>
                      <span className={isLight ? "text-slate-700" : "text-slate-200"}>{item.feature}</span>
                      <span className="font-semibold text-neon">{item.weight.toFixed(4)}</span>
                    </div>
                  ))}
                  {!mlStatus?.coefficients?.length && <p className={`text-sm ${mutedTextClass}`}>No trained coefficient set available yet.</p>}
                </div>
              </div>

              <div className={panelClass}>
                <div className="flex items-center justify-between">
                  <h3 className={`text-sm font-semibold uppercase tracking-[0.18em] ${mutedTextClass}`}>Latest ML Predictions</h3>
                  <button
                    disabled={mlBusy}
                    onClick={() => runMlAction(() => api.predictMl(undefined, 15))}
                    className={secondaryButtonClass}
                  >
                    Refresh Predictions
                  </button>
                </div>
                <div className="mt-4 space-y-2">
                  {(mlPredictions?.predictions ?? []).map((prediction) => (
                    <div key={prediction.event_id} className={`rounded-xl border px-4 py-3 ${isLight ? "border-slate-200 bg-slate-50" : "border-slate-800 bg-slate-950/40"}`}>
                      <div className="flex items-center justify-between gap-3">
                        <span className={`font-semibold ${titleClass}`}>{prediction.process}</span>
                        <span className="rounded-full bg-sky-500/15 px-3 py-1 text-xs font-bold text-sky-200">
                          ML {prediction.ml_score.toFixed(1)}
                        </span>
                      </div>
                      <p className={`mt-1 text-xs ${mutedTextClass}`}>{prediction.action} {"->"} {prediction.target}</p>
                      <p className={`mt-2 text-xs ${subtleTextClass}`}>
                        Heuristic {prediction.heuristic_score.toFixed(1)} | Final {prediction.score.toFixed(1)} | Probability {(prediction.ml_probability * 100).toFixed(1)}%
                      </p>
                    </div>
                  ))}
                  {!mlPredictions?.predictions?.length && <p className={`text-sm ${mutedTextClass}`}>No prediction batch loaded yet.</p>}
                </div>
              </div>
            </div>
          </section>
        )}

        {tab === "Pipeline Status" && (
          <section className="grid gap-4 lg:grid-cols-[1fr,1fr]">
            <div className={panelClass}>
              <h2 className={`text-[1.15rem] font-semibold tracking-[-0.03em] ${titleClass}`}>Live Pipeline Controls</h2>
              <div className="mt-4 grid gap-3">
                <button disabled={busy} onClick={() => runAction(api.rescanWatch)} className={secondaryButtonClass}>
                  Rescan Watch Folder
                </button>
                <button disabled={busy} onClick={() => runAction(api.ingestSamplePack)} className={primaryButtonClass}>
                  Ingest Sample Evidence Pack
                </button>
                <div className="flex gap-2">
                  <input
                    value={pathInput}
                    onChange={(event) => setPathInput(event.target.value)}
                    placeholder="C:\\path\\to\\artifact.evtx"
                    className={`flex-1 ${inputClass}`}
                  />
                  <button disabled={busy || !pathInput} onClick={() => runAction(() => api.ingestPath(pathInput))} className={secondaryButtonClass}>
                    Ingest Path
                  </button>
                </div>
                <label className={`cursor-pointer rounded-xl border border-dashed px-4 py-6 text-center text-sm ${isLight ? "border-slate-300 bg-slate-50 text-slate-700" : "border-slate-700 bg-slate-900/50 text-slate-300"}`}>
                  Upload Artifact
                  <input
                    type="file"
                    className="hidden"
                    onChange={(event) => {
                      const file = event.target.files?.[0]
                      if (file) {
                        runAction(() => api.uploadArtifact(file))
                      }
                    }}
                  />
                </label>
              </div>
            </div>
            <div className={panelClass}>
              <h2 className={`text-[1.15rem] font-semibold tracking-[-0.03em] ${titleClass}`}>Status</h2>
              <div className="mt-4 grid gap-3 text-sm">
                <StatusRow label="State" value={pipeline?.state ?? "loading"} isLight={isLight} />
                <StatusRow label="Watch Path" value={pipeline?.watch_path ?? ""} isLight={isLight} />
                <StatusRow label="Last Message" value={pipeline?.last_message ?? ""} isLight={isLight} />
                <StatusRow label="Last Error" value={pipeline?.last_error ?? "none"} isLight={isLight} />
                <StatusRow label="Last Run" value={pipeline?.last_run_at ?? "never"} isLight={isLight} />
                <StatusRow label="Files" value={pipeline?.ingested_files ?? 0} isLight={isLight} />
                <StatusRow label="Events" value={pipeline?.parsed_events ?? 0} isLight={isLight} />
                <StatusRow label="Duplicates Removed" value={pipeline?.duplicates_removed ?? 0} isLight={isLight} />
                <StatusRow label="Scored Events" value={pipeline?.scored_events ?? 0} isLight={isLight} />
                <StatusRow label="Clusters" value={pipeline?.clusters ?? 0} isLight={isLight} />
                <StatusRow label="Latest Report ID" value={pipeline?.report_id ?? "none"} isLight={isLight} />
              </div>
            </div>
          </section>
        )}
      </main>
    </div>
  )
}

function MetricCard({ label, value, isLight = false }: { label: string; value: string | number; isLight?: boolean }) {
  return (
    <div className={`rounded-[1.4rem] border p-5 shadow-[0_18px_40px_rgba(15,23,42,0.12)] ${isLight ? "border-slate-200 bg-white/92" : "border-slate-800/80 bg-panel/65"}`}>
      <p className={`text-[0.76rem] font-semibold uppercase tracking-[0.22em] ${isLight ? "text-slate-500" : "text-slate-500"}`}>{label}</p>
      <p className={`mt-3 text-[2.35rem] font-semibold tracking-[-0.05em] ${isLight ? "text-slate-950" : "text-white"}`}>{value}</p>
    </div>
  )
}

function EventTable({
  events,
  selected,
  onSelect,
  isLight = false
}: {
  events: TimelineEvent[]
  selected: string | null
  onSelect: (event: TimelineEvent) => void
  isLight?: boolean
}) {
  return (
    <div className={`mt-4 overflow-hidden rounded-[1.25rem] border ${isLight ? "border-slate-200 bg-white/80" : "border-slate-800/80 bg-slate-950/20"}`}>
      <div className="max-h-[620px] overflow-auto">
        <table className="w-full text-left text-[0.92rem]">
          <thead className={`sticky top-0 text-[0.68rem] uppercase tracking-[0.2em] ${isLight ? "bg-slate-100 text-slate-500" : "bg-slate-900/95 text-slate-500"}`}>
            <tr>
              <th className="px-3 py-3">Time</th>
              <th className="px-3 py-3">Artifact</th>
              <th className="px-3 py-3">Process</th>
              <th className="px-3 py-3">Action</th>
              <th className="px-3 py-3">Target</th>
              <th className="px-3 py-3">Score</th>
            </tr>
          </thead>
          <tbody>
            {events.map((event) => (
              <tr
                key={event.event_id}
                onClick={() => onSelect(event)}
                className={`cursor-pointer border-t ${isLight ? "border-slate-200 hover:bg-slate-100" : "border-slate-800/80 hover:bg-slate-900/70"} ${
                  selected === event.event_id ? (isLight ? "bg-slate-100" : "bg-slate-900/70") : ""
                }`}
              >
                <td className={`px-3 py-3 ${isLight ? "text-slate-700" : "text-slate-300"}`}>{new Date(event.timestamp).toLocaleString()}</td>
                <td className={`px-3 py-3 ${isLight ? "text-slate-700" : "text-slate-300"}`}>{event.artifact_type}</td>
                <td className={`px-3 py-3 font-semibold tracking-[-0.02em] ${isLight ? "text-slate-950" : "text-white"}`}>{event.process}</td>
                <td className={`px-3 py-3 ${isLight ? "text-slate-700" : "text-slate-300"}`}>{event.action}</td>
                <td className={`max-w-xs truncate px-3 py-3 ${isLight ? "text-slate-500" : "text-slate-400"}`}>{event.target}</td>
                <td className="px-3 py-3">
                  <span className={`rounded-full px-2 py-1 text-xs font-bold ${scoreClass(event.score)}`}>{event.score.toFixed(1)}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

function EventList({
  events,
  selected,
  onSelect,
  isLight = false
}: {
  events: TimelineEvent[]
  selected: string | null
  onSelect: (event: TimelineEvent) => void
  isLight?: boolean
}) {
  return (
    <div className="mt-4 space-y-2">
      {events.map((event) => (
        <button
          key={event.event_id}
          onClick={() => onSelect(event)}
          className={`w-full rounded-xl border px-4 py-3 text-left text-sm transition ${
            selected === event.event_id
              ? isLight ? "border-sky-500 bg-sky-50" : "border-neon bg-slate-900"
              : isLight ? "border-slate-200 bg-white/75 hover:bg-slate-50" : "border-slate-800 bg-slate-900/40 hover:bg-slate-900"
          }`}
        >
          <div className="flex items-center justify-between gap-3">
            <span className={`font-medium ${isLight ? "text-slate-950" : "text-white"}`}>{event.process}</span>
            <span className={`rounded-full px-2 py-1 text-xs font-bold ${scoreClass(event.score)}`}>{event.score.toFixed(1)}</span>
          </div>
          <p className={`mt-1 text-xs ${isLight ? "text-slate-500" : "text-slate-400"}`}>{event.action} {"->"} {event.target}</p>
        </button>
      ))}
    </div>
  )
}

function EventDetail({ event, isLight = false }: { event: TimelineEvent | null; isLight?: boolean }) {
  if (!event) {
    return <div className={`rounded-2xl border p-5 text-sm ${isLight ? "border-slate-200 bg-white/92 text-slate-600" : "border-slate-800 bg-panel/70 text-slate-400"}`}>Select an event to inspect details.</div>
  }
  return (
    <div className={`rounded-2xl border p-5 ${isLight ? "border-slate-200 bg-white/92" : "border-slate-800 bg-panel/70"}`}>
      <h2 className={`text-[1.12rem] font-semibold tracking-[-0.03em] ${isLight ? "text-slate-950" : "text-white"}`}>Event Detail</h2>
      <p className={`mt-2 break-all text-xs ${isLight ? "text-slate-500" : "text-slate-500"}`}>{event.event_id}</p>
      <div className="mt-4 grid gap-2 text-sm">
        <StatusRow label="Time" value={new Date(event.timestamp).toLocaleString()} isLight={isLight} />
        <StatusRow label="Artifact" value={event.artifact_type} isLight={isLight} />
        <StatusRow label="Host/User" value={`${event.host} / ${event.user}`} isLight={isLight} />
        <StatusRow label="Process" value={event.process} isLight={isLight} />
        <StatusRow label="Action" value={event.action} isLight={isLight} />
        <StatusRow label="Target" value={event.target} isLight={isLight} />
        <StatusRow label="Value" value={event.value} isLight={isLight} />
        <StatusRow label="Severity" value={event.severity} isLight={isLight} />
        <StatusRow label="Confidence" value={event.confidence.toFixed(2)} isLight={isLight} />
        <StatusRow label="Heuristic Score" value={event.heuristic_score.toFixed(1)} isLight={isLight} />
        <StatusRow label="ML Score" value={event.ml_probability !== null ? `${event.ml_score.toFixed(1)} (${(event.ml_probability * 100).toFixed(1)}%)` : "not applied"} isLight={isLight} />
        <StatusRow label="Score" value={event.score.toFixed(1)} isLight={isLight} />
        <StatusRow label="Cluster" value={event.cluster_id ?? "none"} isLight={isLight} />
        <StatusRow label="Source" value={event.source_path} isLight={isLight} />
      </div>
      <h3 className="mt-5 text-xs font-semibold uppercase tracking-[0.2em] text-slate-500">Score Explanation</h3>
      <ul className={`mt-3 space-y-2 text-[0.94rem] leading-7 ${isLight ? "text-slate-800" : "text-slate-200"}`}>
        {event.score_reasons.map((reason, idx) => (
          <li key={`${event.event_id}-${idx}`} className={`rounded-xl px-4 py-2 ${isLight ? "bg-slate-50" : "bg-slate-900/60"}`}>{reason}</li>
        ))}
      </ul>
      <h3 className="mt-5 text-xs font-semibold uppercase tracking-[0.2em] text-slate-500">Feature Contributions</h3>
      <ContributionList items={event.feature_contributions} emptyMessage="No heuristic feature contributions available." isLight={isLight} />
      <h3 className="mt-5 text-xs font-semibold uppercase tracking-[0.2em] text-slate-500">ML Contribution View</h3>
      <ContributionList items={event.ml_explanation} emptyMessage="No ML contribution data available for this event." isLight={isLight} />
      <h3 className="mt-5 text-xs font-semibold uppercase tracking-[0.2em] text-slate-500">Raw Parser JSON</h3>
      <pre className={`mt-3 max-h-80 overflow-auto whitespace-pre-wrap rounded-xl p-4 font-mono text-xs leading-5 ${isLight ? "bg-slate-50 text-slate-700" : "bg-slate-950/60 text-slate-300"}`}>
        {JSON.stringify(event.raw_json, null, 2)}
      </pre>
    </div>
  )
}

function StatusRow({ label, value, isLight = false }: { label: string; value: string | number; isLight?: boolean }) {
  return (
    <div className={`flex items-start justify-between gap-4 rounded-xl px-4 py-3 ${isLight ? "bg-slate-50" : "bg-slate-900/50"}`}>
      <span className="text-[0.68rem] font-semibold uppercase tracking-[0.2em] text-slate-500">{label}</span>
      <span className={`max-w-md break-all text-right text-[0.94rem] leading-6 ${isLight ? "text-slate-800" : "text-slate-200"}`}>{value}</span>
    </div>
  )
}

function scoreClass(score: number): string {
  if (score >= 75) return "bg-red-900 text-red-50 border border-red-950 shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]"
  if (score >= 50) return "bg-amber-900 text-amber-50 border border-amber-950 shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]"
  return "bg-emerald-900 text-emerald-50 border border-emerald-950 shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]"
}

function BarPanel({ title, items, compact = false, isLight = false }: { title: string; items: Array<{ label: string; count: number }>; compact?: boolean; isLight?: boolean }) {
  const maxCount = Math.max(...items.map((item) => item.count), 1)
  if (!compact) {
    return (
      <div className={`rounded-xl border p-4 ${isLight ? "border-slate-200 bg-slate-50" : "border-slate-800 bg-slate-950/25"}`}>
        {title && <h4 className={`text-[1rem] font-semibold tracking-[-0.02em] ${isLight ? "text-slate-950" : "text-white"}`}>{title}</h4>}
        <div className="mt-4 grid gap-3 sm:grid-cols-2">
          {items.map((item) => (
            <div key={item.label} className={`rounded-2xl border p-4 ${isLight ? "border-slate-200 bg-white" : "border-slate-800 bg-slate-950/45"}`}>
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <p className={`text-[0.72rem] font-semibold uppercase tracking-[0.2em] ${isLight ? "text-slate-500" : "text-slate-500"}`}>
                    {formatAnalyticsLabel(item.label)}
                  </p>
                  <p className={`mt-3 text-[1.9rem] font-semibold tracking-[-0.04em] ${isLight ? "text-slate-950" : "text-white"}`}>
                    {item.count}
                  </p>
                </div>
                <span className={`mt-1 inline-flex h-3.5 w-3.5 rounded-full ${analyticsAccent(item.label)}`} />
              </div>
              <div className={`mt-4 h-3 overflow-hidden rounded-full ${isLight ? "bg-slate-200" : "bg-slate-800"}`}>
                <div
                  className={`h-full rounded-full ${analyticsAccent(item.label)}`}
                  style={{ width: `${Math.max((item.count / maxCount) * 100, 6)}%` }}
                />
              </div>
            </div>
          ))}
          {!items.length && <p className={`text-sm ${isLight ? "text-slate-500" : "text-slate-400"}`}>No data available.</p>}
        </div>
      </div>
    )
  }
  return (
    <div className="space-y-3">
      <div className="mt-3 space-y-3">
        {items.map((item) => (
          <div key={item.label}>
            <div className={`mb-2 flex items-center justify-between gap-3 ${isLight ? "text-slate-600" : "text-slate-400"}`}>
              <span className="truncate text-[0.88rem] font-medium">{formatAnalyticsLabel(item.label)}</span>
              <span className={`text-[1rem] font-semibold ${isLight ? "text-slate-900" : "text-slate-100"}`}>{item.count}</span>
            </div>
            <div className={`h-3 overflow-hidden rounded-full ${isLight ? "bg-slate-200" : "bg-slate-800"}`}>
              <div
                className={`h-full rounded-full ${analyticsAccent(item.label)}`}
                style={{ width: `${Math.max((item.count / maxCount) * 100, 4)}%` }}
              />
            </div>
          </div>
        ))}
        {!items.length && <p className={`text-sm ${isLight ? "text-slate-500" : "text-slate-400"}`}>No data available.</p>}
      </div>
    </div>
  )
}

function formatAnalyticsLabel(label: string): string {
  const normalized = label.trim().toLowerCase()
  const mappings: Record<string, string> = {
    low: "Low Severity",
    medium: "Medium Severity",
    high: "High Severity",
    critical: "Critical Severity",
    "0-24": "0-24 Informational",
    "25-49": "25-49 Low Risk",
    "50-74": "50-74 Elevated",
    "75-100": "75-100 High Risk",
  }
  return mappings[normalized] ?? label.replace(/_/g, " ")
}

function analyticsAccent(label: string): string {
  const normalized = label.trim().toLowerCase()
  if (normalized === "critical" || normalized === "75-100") return "bg-[linear-gradient(90deg,#ef4444_0%,#f97316_100%)]"
  if (normalized === "high" || normalized === "50-74") return "bg-[linear-gradient(90deg,#f59e0b_0%,#f97316_100%)]"
  if (normalized === "medium" || normalized === "25-49") return "bg-[linear-gradient(90deg,#38bdf8_0%,#6366f1_100%)]"
  return "bg-[linear-gradient(90deg,#22c55e_0%,#14b8a6_100%)]"
}

function TimelineBars({ items, isLight = false }: { items: Array<{ bucket: string; count: number }>; isLight?: boolean }) {
  const visibleItems = items.slice(-12)
  const maxCount = Math.max(...visibleItems.map((item) => item.count), 1)
  return (
    <div className={`mt-5 rounded-[1.2rem] border p-5 ${isLight ? "border-slate-200 bg-slate-50" : "border-slate-800 bg-slate-950/25"}`}>
      <div className="mb-4 flex items-center justify-between">
        <p className={`text-sm font-semibold ${isLight ? "text-slate-800" : "text-slate-200"}`}>Last {visibleItems.length} activity buckets</p>
        <p className="text-[0.7rem] font-semibold uppercase tracking-[0.18em] text-slate-500">UTC</p>
      </div>
      <div className="grid auto-cols-[minmax(96px,1fr)] grid-flow-col gap-3 overflow-x-auto pb-2">
        {visibleItems.map((item) => {
          const [day, time = "00:00"] = item.bucket.slice(5).split(" ")
          return (
          <div key={item.bucket} className={`rounded-2xl border p-3 ${isLight ? "border-slate-200 bg-white" : "border-slate-800 bg-slate-950/40"}`}>
            <div className={`text-center text-[1.05rem] font-semibold ${isLight ? "text-slate-950" : "text-white"}`}>{item.count}</div>
            <div className={`mt-3 flex h-44 w-full items-end rounded-xl px-2 ${isLight ? "bg-slate-100" : "bg-slate-900/70"}`}>
              <div
                className="w-full rounded-xl bg-[linear-gradient(180deg,#22d3ee_0%,#2563eb_100%)]"
                style={{ height: `${Math.max((item.count / maxCount) * 100, 8)}%` }}
              />
            </div>
            <div className="mt-3 text-center">
              <div className={`text-[0.82rem] font-semibold ${isLight ? "text-slate-700" : "text-slate-300"}`}>{day}</div>
              <div className="text-[0.68rem] uppercase tracking-[0.16em] text-slate-500">{time}</div>
            </div>
          </div>
        )})}
        {!visibleItems.length && <p className={`text-sm ${isLight ? "text-slate-500" : "text-slate-400"}`}>No timeline data available.</p>}
      </div>
    </div>
  )
}

function ContributionList({ items, emptyMessage, isLight = false }: { items: ScoreContribution[]; emptyMessage: string; isLight?: boolean }) {
  if (!items.length) {
    return <p className={`mt-3 text-sm ${isLight ? "text-slate-500" : "text-slate-400"}`}>{emptyMessage}</p>
  }
  return (
    <div className="mt-3 space-y-2">
      {items.map((item, index) => (
        <div key={`${item.feature}-${index}`} className={`rounded-xl border px-4 py-3 text-sm ${isLight ? "border-slate-200 bg-slate-50" : "border-slate-800 bg-slate-950/35"}`}>
          <div className="flex items-center justify-between gap-3">
            <span className={`font-semibold ${isLight ? "text-slate-950" : "text-white"}`}>{item.feature}</span>
            <span className="text-xs text-neon">
              {item.points !== undefined ? `${item.points.toFixed(2)} pts` : `${(item.influence ?? 0).toFixed(4)} influence`}
            </span>
          </div>
          <p className={`mt-1 text-xs ${isLight ? "text-slate-500" : "text-slate-400"}`}>
            value {item.value.toFixed(4)} | weight {item.weight.toFixed(4)}
          </p>
          {item.reason && <p className={`mt-2 text-sm leading-6 ${isLight ? "text-slate-800" : "text-slate-200"}`}>{item.reason}</p>}
        </div>
      ))}
    </div>
  )
}

function ReportDocument({ markdown, isLight = false }: { markdown: string; isLight?: boolean }) {
  if (!markdown.trim()) {
    return (
      <div className={`mt-4 rounded-xl border p-5 text-sm ${isLight ? "border-slate-200 bg-slate-50 text-slate-500" : "border-slate-800 bg-slate-950/40 text-slate-400"}`}>
        No report generated yet.
      </div>
    )
  }

  const blocks = parseReportMarkdown(markdown)

  return (
    <div className="mt-5 space-y-4">
      {blocks.map((block, index) => {
        if (block.type === "h1") {
          return (
            <div key={`h1-${index}`} className={`rounded-2xl border p-6 ${isLight ? "border-slate-200 bg-white" : "border-slate-800 bg-slate-950/50"}`}>
              <p className="text-xs font-semibold uppercase tracking-[0.25em] text-neon">RAG-Generated Forensic Report</p>
              <h3 className={`mt-3 text-[1.7rem] font-semibold tracking-[-0.04em] ${isLight ? "text-slate-950" : "text-white"}`}>{block.content}</h3>
            </div>
          )
        }
        if (block.type === "h2") {
          return (
            <div key={`h2-${index}`} className="pt-2">
              <h4 className={`text-[1.1rem] font-semibold tracking-[-0.03em] ${isLight ? "text-slate-950" : "text-white"}`}>{block.content}</h4>
              <div className={`mt-2 h-px ${isLight ? "bg-slate-200" : "bg-slate-800"}`} />
            </div>
          )
        }
        if (block.type === "paragraph") {
          return (
            <div key={`p-${index}`} className={`rounded-xl border p-5 ${isLight ? "border-slate-200 bg-slate-50" : "border-slate-800 bg-slate-950/30"}`}>
              <p className={`text-[0.98rem] leading-7 ${isLight ? "text-slate-800" : "text-slate-200"}`}>{block.content}</p>
            </div>
          )
        }
        if (block.type === "list") {
          return (
            <div key={`list-${index}`} className="space-y-3">
              {block.items.map((item, itemIndex) => (
                <div
                  key={`list-item-${index}-${itemIndex}`}
                  className={`rounded-xl border px-5 py-4 text-[0.98rem] leading-7 ${isLight ? "border-slate-200 bg-slate-50 text-slate-800" : "border-slate-800 bg-slate-950/30 text-slate-200"}`}
                >
                  <span className="mr-2 text-neon">*</span>
                  {item}
                </div>
              ))}
            </div>
          )
        }
        if (block.type === "table") {
          return (
            <div key={`table-${index}`} className={`overflow-hidden rounded-xl border ${isLight ? "border-slate-200 bg-slate-50" : "border-slate-800 bg-slate-950/30"}`}>
              <div className="max-h-[460px] overflow-auto">
                <table className="w-full text-left text-[0.92rem]">
                  <thead className={`sticky top-0 text-[0.68rem] uppercase tracking-[0.2em] ${isLight ? "bg-slate-100 text-slate-500" : "bg-slate-900 text-slate-500"}`}>
                    <tr>
                      {block.headers.map((header) => (
                        <th key={header} className="px-4 py-3">{header}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {block.rows.map((row, rowIndex) => (
                      <tr key={`row-${index}-${rowIndex}`} className={`border-t ${isLight ? "border-slate-200" : "border-slate-800"}`}>
                        {row.map((cell, cellIndex) => (
                          <td key={`cell-${index}-${rowIndex}-${cellIndex}`} className={`px-4 py-3 ${isLight ? "text-slate-800" : "text-slate-200"}`}>
                            {cell}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )
        }
        return null
      })}
    </div>
  )
}

type ReportBlock =
  | { type: "h1" | "h2" | "paragraph"; content: string }
  | { type: "list"; items: string[] }
  | { type: "table"; headers: string[]; rows: string[][] }

function parseReportMarkdown(markdown: string): ReportBlock[] {
  const lines = markdown.split(/\r?\n/)
  const blocks: ReportBlock[] = []
  let index = 0

  while (index < lines.length) {
    const line = lines[index].trim()
    if (!line) {
      index += 1
      continue
    }

    if (line.startsWith("# ")) {
      blocks.push({ type: "h1", content: cleanMarkdownText(line.slice(2)) })
      index += 1
      continue
    }

    if (line.startsWith("## ")) {
      blocks.push({ type: "h2", content: cleanMarkdownText(line.slice(3)) })
      index += 1
      continue
    }

    if (line.startsWith("|") && line.endsWith("|")) {
      const headers = splitTableRow(line)
      index += 1
      if (index < lines.length && /^\|[\s\-:|]+\|$/.test(lines[index].trim())) {
        index += 1
      }
      const rows: string[][] = []
      while (index < lines.length && lines[index].trim().startsWith("|") && lines[index].trim().endsWith("|")) {
        rows.push(splitTableRow(lines[index].trim()))
        index += 1
      }
      blocks.push({ type: "table", headers, rows })
      continue
    }

    if (line.startsWith("- ")) {
      const items: string[] = []
      while (index < lines.length && lines[index].trim().startsWith("- ")) {
        items.push(cleanMarkdownText(lines[index].trim().slice(2)))
        index += 1
      }
      blocks.push({ type: "list", items })
      continue
    }

    const paragraph: string[] = []
    while (
      index < lines.length &&
      lines[index].trim() &&
      !lines[index].trim().startsWith("# ") &&
      !lines[index].trim().startsWith("## ") &&
      !lines[index].trim().startsWith("- ") &&
      !(lines[index].trim().startsWith("|") && lines[index].trim().endsWith("|"))
    ) {
      paragraph.push(lines[index].trim())
      index += 1
    }
    if (paragraph.length) {
      blocks.push({ type: "paragraph", content: cleanMarkdownText(paragraph.join(" ")) })
    }
  }

  return blocks
}

function splitTableRow(line: string): string[] {
  return line
    .split("|")
    .slice(1, -1)
    .map((cell) => cleanMarkdownText(cell.trim()))
}

function cleanMarkdownText(text: string): string {
  return text.replace(/\*\*(.*?)\*\*/g, "$1").replace(/`([^`]*)`/g, "$1").trim()
}

function formatMetric(value: number | undefined): string {
  if (value === undefined || Number.isNaN(value)) {
    return "n/a"
  }
  return value.toFixed(3)
}
