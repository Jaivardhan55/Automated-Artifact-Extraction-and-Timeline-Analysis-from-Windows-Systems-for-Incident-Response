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
  TimelineEvent,
  TimelinePage,
  UsbDemoFilesPayload,
  UsbReconstructPayload,
  UsbStatusPayload
} from "./types"

const API_BASE = import.meta.env.VITE_API_BASE ?? "http://127.0.0.1:8000"

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, init)
  if (!response.ok) {
    throw new Error(await response.text())
  }
  return (await response.json()) as T
}

export function openEventStream(onMessage: () => void): EventSource {
  const source = new EventSource(`${API_BASE}/api/stream/events`)
  source.onmessage = () => onMessage()
  return source
}

type AnalyticsFilterParams = {
  startTime?: string
  endTime?: string
  artifactType?: string
  user?: string
  host?: string
  minScore?: number
  severity?: string
  query?: string
}

function buildQuery(params: Record<string, string | number | undefined | null>): string {
  const search = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue
    search.set(key, String(value))
  }
  const query = search.toString()
  return query ? `?${query}` : ""
}

export const api = {
  getOverview: () => requestJson<OverviewPayload>("/api/overview"),
  getAnalyticsSummary: (filters?: AnalyticsFilterParams) =>
    requestJson<AnalyticsSummaryPayload>(
      `/api/analytics/summary${buildQuery({
        start_time: filters?.startTime,
        end_time: filters?.endTime,
        artifact_type: filters?.artifactType,
        user: filters?.user,
        host: filters?.host,
        min_score: filters?.minScore,
        severity: filters?.severity,
        query: filters?.query,
      })}`
    ),
  getTimeline: (page = 1, minScore = 0, query = "") =>
    requestJson<TimelinePage>(`/api/timeline?page=${page}&page_size=100&min_score=${minScore}&query=${encodeURIComponent(query)}`),
  getSuspicious: () => requestJson<TimelineEvent[]>("/api/events/suspicious?limit=100"),
  getEvent: (eventId: string) => requestJson<TimelineEvent>(`/api/events/${eventId}`),
  getClusters: () => requestJson<IncidentCluster[]>("/api/clusters"),
  getLatestReport: () => requestJson<InvestigationReport | null>("/api/reports/latest"),
  getPipelineStatus: () => requestJson<PipelineStatus>("/api/pipeline/status"),
  getMlStatus: () => requestJson<MLStatusPayload>("/api/ml/status"),
  getUsbStatus: () => requestJson<UsbStatusPayload>("/api/usb/status"),
  getUsbDemoFiles: () => requestJson<UsbDemoFilesPayload>("/api/usb/demo-files"),
  generateMlDataset: (seed = 1337, suspiciousChains = 120, normalChains = 180, targetSizeMb?: number) =>
    requestJson<MLDatasetPayload>("/api/ml/dataset/generate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ seed, suspicious_chains: suspiciousChains, normal_chains: normalChains, target_size_mb: targetSizeMb ?? null })
    }),
  trainMlModel: (datasetPath?: string, seed = 1337, suspiciousChains = 120, normalChains = 180, targetSizeMb?: number) =>
    requestJson<MLTrainPayload>("/api/ml/train", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        dataset_path: datasetPath ?? null,
        seed,
        suspicious_chains: suspiciousChains,
        normal_chains: normalChains,
        target_size_mb: targetSizeMb ?? null
      })
    }),
  predictMl: (eventIds?: string[], limit = 25) =>
    requestJson<MLPredictPayload>("/api/ml/predict", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ event_ids: eventIds ?? null, limit })
    }),
  rescanWatch: () => requestJson<unknown>("/api/ingest/rescan-watch", { method: "POST" }),
  ingestSamplePack: () => requestJson<unknown>("/api/ingest/sample-pack", { method: "POST" }),
  rebuildClusters: () => requestJson<IncidentCluster[]>("/api/clusters/rebuild", { method: "POST" }),
  generateReport: () => requestJson<InvestigationReport>("/api/reports/generate", { method: "POST" }),
  reconstructUsb: () => requestJson<UsbReconstructPayload>("/api/usb/reconstruct", { method: "POST" }),
  uploadArtifact: async (file: File) => {
    const data = new FormData()
    data.append("file", file)
    return requestJson<unknown>("/api/ingest/upload", { method: "POST", body: data })
  },
  ingestPath: async (path: string) =>
    requestJson<unknown>("/api/ingest/path", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path })
    })
}
