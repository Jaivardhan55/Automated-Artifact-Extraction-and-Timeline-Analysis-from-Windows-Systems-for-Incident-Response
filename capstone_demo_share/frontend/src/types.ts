export type Severity = "low" | "medium" | "high" | "critical"

export interface ScoreContribution {
  feature: string
  value: number
  weight: number
  points?: number
  influence?: number
  reason?: string
}

export interface TimelineEvent {
  event_id: string
  timestamp: string
  artifact_type: string
  source_path: string
  host: string
  user: string
  process: string
  action: string
  target: string
  value: string
  severity: Severity
  confidence: number
  raw_json: Record<string, unknown>
  evidence_hash: string
  parser_name: string
  heuristic_score: number
  score: number
  score_reasons: string[]
  score_features: Record<string, number>
  feature_contributions: ScoreContribution[]
  ml_probability: number | null
  ml_score: number
  ml_explanation: ScoreContribution[]
  cluster_id: number | null
  duplicate_of: string | null
  ingested_at: string
}

export interface MLStatusPayload {
  status: string
  algorithm: string
  model_path: string
  dataset_path: string
  metrics: Record<string, number>
  feature_names: string[]
  coefficients: Array<{ feature: string; weight: number }>
  sample_count: number
  positive_samples: number
  negative_samples: number
  trained_at: string | null
  last_error: string | null
}

export interface OverviewPayload {
  total_events: number
  suspicious_events: number
  cluster_count: number
  artifact_counts: Record<string, number>
  recent_events: TimelineEvent[]
  pipeline: PipelineStatus
  ml_status: MLStatusPayload
}

export interface AnalyticsBucket {
  label: string
  count: number
}

export interface AnalyticsTimelineBucket {
  bucket: string
  count: number
}

export interface AnalyticsClusterSummary {
  cluster_id: number
  label: string
  score: number
  event_count: number
  summary: string
}

export interface AnalyticsSummaryPayload {
  total_events: number
  suspicious_events: number
  cluster_count: number
  unique_hosts: number
  unique_users: number
  severity_counts: Record<string, number>
  artifact_counts: Record<string, number>
  score_bands: Record<string, number>
  top_processes: AnalyticsBucket[]
  top_hosts: AnalyticsBucket[]
  top_users: AnalyticsBucket[]
  timeline_activity: AnalyticsTimelineBucket[]
  clusters: AnalyticsClusterSummary[]
}

export interface TimelinePage {
  total: number
  page: number
  page_size: number
  items: TimelineEvent[]
}

export interface IncidentCluster {
  cluster_id: number
  label: string
  event_count: number
  score: number
  summary: string
  events: TimelineEvent[]
}

export interface InvestigationReport {
  id: number
  title: string
  generated_by: string
  created_at: string
  content_markdown: string
}

export interface PipelineStatus {
  state: string
  watch_path: string
  last_message: string
  last_error: string | null
  last_run_at: string | null
  ingested_files: number
  parsed_events: number
  duplicates_removed: number
  scored_events: number
  clusters: number
  report_id: number | null
}

export interface UsbDrive {
  drive_letter: string
  volume_name: string
  file_system: string
  size: number
  free_space: number
}

export interface UsbStatusPayload {
  mounted_drives: UsbDrive[]
  recent_events: TimelineEvent[]
  pending_sessions: number
  buffered_live_events: number
  activity_log: string
  payload_dir: string
}

export interface UsbReconstructPayload {
  imported_events: number
  report: InvestigationReport
  status: UsbStatusPayload
}

export interface UsbDemoFilesPayload {
  payload_dir: string
  files: string[]
}

export interface MLDatasetPayload {
  dataset_path: string
  seed: number
  records: number
  suspicious_records: number
  normal_records: number
  size_bytes: number
  size_mb: number
  target_size_mb: number | null
  scenarios: Record<string, number>
}

export interface MLTrainPayload {
  algorithm: string
  dataset_path: string
  model_path: string
  metrics: Record<string, number>
  feature_names: string[]
  coefficients: Array<{ feature: string; weight: number }>
  sample_count: number
}

export interface MLPredictPayload {
  predictions: Array<{
    event_id: string
    process: string
    action: string
    target: string
    heuristic_score: number
    score: number
    ml_probability: number
    ml_score: number
    ml_explanation: ScoreContribution[]
  }>
  model_status: MLStatusPayload
}
