import type { Severity, ScanStatus, VerificationStatus } from "./types";

export function formatDate(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function formatBytes(bytes: number | null | undefined): string {
  if (!bytes) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export const SEVERITY_STYLES: Record<Severity, string> = {
  Critical: "bg-red-100 text-red-900 ring-red-300",
  High: "bg-red-50 text-red-700 ring-red-200",
  Medium: "bg-amber-50 text-amber-800 ring-amber-200",
  Low: "bg-sky-50 text-sky-800 ring-sky-200",
  Informational: "bg-slate-100 text-slate-700 ring-slate-200",
};

export const SEVERITY_FILL: Record<Severity, string> = {
  Critical: "#7f1d1d",
  High: "#b91c1c",
  Medium: "#b45309",
  Low: "#0369a1",
  Informational: "#64748b",
};

export const STATUS_STYLES: Record<ScanStatus, string> = {
  uploaded: "bg-slate-100 text-slate-700 ring-slate-200",
  queued: "bg-indigo-50 text-indigo-700 ring-indigo-200",
  running: "bg-blue-50 text-blue-700 ring-blue-200",
  completed: "bg-emerald-50 text-emerald-700 ring-emerald-200",
  failed: "bg-red-50 text-red-700 ring-red-200",
  cancelled: "bg-slate-100 text-slate-600 ring-slate-200",
};

export const VERIFICATION_LABELS: Record<VerificationStatus, string> = {
  unreviewed: "Unreviewed",
  needs_review: "Needs review",
  confirmed: "Confirmed by analyst",
  false_positive: "False positive",
};

export function errorText(error: unknown): string {
  if (error instanceof Error) return error.message;
  return "Something went wrong. Try again.";
}
