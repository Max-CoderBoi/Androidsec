export type Severity = "Critical" | "High" | "Medium" | "Low" | "Informational";
export type ScanMode = "static";
export const SEVERITIES: Severity[] = ["Critical", "High", "Medium", "Low", "Informational"];

export type ScanStatus = "uploaded" | "queued" | "running" | "completed" | "failed" | "cancelled";
export type VerificationStatus = "unreviewed" | "needs_review" | "confirmed" | "false_positive";
export type CorrelationStatus = "suggested" | "accepted" | "rejected" | "needs_review";
export type EvidenceType = "frida_log" | "burp_request" | "burp_response" | "screenshot" | "manual_observation" | "other";

export const EVIDENCE_TYPE_LABELS: Record<EvidenceType, string> = {
  frida_log: "Frida log",
  burp_request: "Burp request",
  burp_response: "Burp response",
  screenshot: "Screenshot reference",
  manual_observation: "Manual observation",
  other: "Other",
};

export const OBSERVED_LABELS: Record<string, string> = {
  cleartext_traffic: "Cleartext traffic observed",
  unauthorized_component_access: "Component reachable without expected authorisation",
  sensitive_value_exposed: "Sensitive value exposed",
  auth_bypass_or_weakness: "Authentication weakness observed",
  other: "Other",
};

export interface Scan {
  id: string;
  original_filename: string;
  sha256: string;
  size_bytes: number;
  status: ScanStatus;
  provider?: string;
  provider_scan_id?: string | null;
  analysis_type?: ScanMode;
  provider_status?: string | null;
  provider_progress?: number | null;
  provider_retry_at?: string | null;
  status_message: string;
  error_code: string | null;
  error_summary: string | null;
  package_name: string | null;
  app_name?: string | null;
  version_name: string | null;
  mobsf_hash?: string | null;
  mobsf_scan_type?: string | null;
  security_score?: string | number | null;
  permissions?: unknown;
  trackers?: unknown;
  malware_indicators?: unknown;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
  summary: { finding_count: number; severity_counts: Partial<Record<Severity, number>> };
  provider_report_summary?: ProviderReportSummary | null;
  evidence_count?: number;
  correlation_count?: number;
}

export interface ProviderReportSummary {
  tool?: string;
  schema_version?: string;
  generated_at?: string;
  application?: { package?: string; platform?: string; version?: string };
  summary?: Record<string, number>;
  network_coverage?: { discovered?: number; assessed?: number; not_assessed?: number; active_testing?: boolean; reason?: string; statement?: string };
  control_coverage?: { total_controls?: number; tested_controls?: number; not_tested_controls?: number; tested_percentage?: number };
  entry_points_count?: number;
  attack_chains_count?: number;
}

export interface Finding {
  id: string;
  scan_id: string;
  title: string;
  description: string;
  recommendation?: string;
  reference?: string | null;
  severity: Severity;
  category: string;
  source: string;
  masvs_category: string | null;
  cwe: string | null;
  owasp_mobile: string | null;
  file_path: string | null;
  component: string | null;
  endpoint: string | null;
  evidence_summary: string;
  provider_analysis?: ProviderAnalysis;
  verification_status: VerificationStatus;
  verification_note: string;
  provider_ref?: { section: string | null; rule_id: string | null };
  mobsf_ref?: { section: string; rule_id: string | null };
  cvss_score?: number | string | null;
  created_at: string;
  latest_remediation?: Remediation | null;
  related_correlations?: Correlation[];
}

export interface Evidence {
  id: string;
  scan_id: string;
  finding_id: string | null;
  type: EvidenceType;
  title: string;
  notes: string;
  observed_behavior: string | null;
  observed_at: string;
  source_tool: string;
  host: string | null;
  endpoint: string | null;
  component: string | null;
  app_file_path: string | null;
  method: string | null;
  original_filename: string | null;
  sha256: string | null;
  excerpt: string;
}

export interface Correlation {
  id: string;
  scan_id: string;
  rule_id: string;
  rule_title: string;
  kind: "static_dynamic" | "duplicate";
  source_finding_ids: string[];
  evidence_ids: string[];
  match_strength: "strong" | "moderate";
  match_reason: string;
  status: CorrelationStatus;
  review_note: string;
  stale?: boolean;
}

export interface Remediation {
  id: string;
  finding_id: string;
  status: string;
  summary: string;
  why_it_matters: string;
  potential_impact: string;
  recommended_fixes: string[];
  verification_steps: string[];
  code_example: string | null;
  limitations: string;
  model_name: string;
  generated_at: string;
  advisory?: boolean;
  finding_title?: string;
  finding_severity?: Severity | null;
  finding_category?: string | null;
  finding_description?: string;
  scanner_recommendation?: string;
  provider_validation_status?: string;
  provider_validation_note?: string;
  scan_filename?: string;
}

export interface ProviderAnalysis {
  location?: string;
  module?: string;
  finding_class?: string;
  status?: string;
  ai_analysis?: string;
  ai_reason?: string;
  ai_confidence?: string;
  ai_exploitability?: string;
  agent_validation_status?: string;
  agent_validation_note?: string;
  agent_validation_issues?: string[];
  agent_review_required?: boolean;
  agent_verified?: boolean;
  agent_remediation?: string;
  agent_executive_summary?: string;
  agent_narrative?: string;
  cvss_vector?: string;
  cvss_v31_vector?: string;
  standard?: { catalog_id?: string; maswe?: string; maswe_title?: string; kind?: string };
  ai_attack_chains?: string[];
}

export interface Report {
  id: string;
  scan_id: string;
  report_filename: string;
  sha256: string;
  size_bytes: number;
  created_at: string;
}

export interface DashboardSummary {
  total_scans: number;
  completed_scans: number;
  open_findings: number;
  confirmed_findings: number;
  correlated_relationships: number;
  generated_remediations: number;
  scan_status_counts: Partial<Record<ScanStatus, number>>;
  severity_counts: Partial<Record<Severity, number>>;
  top_categories: { category: string; count: number }[];
  recent_scans: { id: string; original_filename: string; status: ScanStatus; created_at: string; package_name: string | null }[];
}

export interface SystemStatus {
  database: { configured: boolean; reachable: boolean };
  gomobsec: { configured: boolean; reachable: boolean; base_url: string; enabled: boolean };
  groq: { configured: boolean; model: string };
  storage: { max_apk_mb: number; max_evidence_mb: number };
}

export interface User {
  id: string;
  email: string;
}
