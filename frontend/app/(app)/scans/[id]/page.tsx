"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { use, useCallback, useEffect, useState } from "react";
import { SeverityChart } from "@/components/severity-chart";
import { Alert, ConfirmDialog, EmptyState, PageHeader, SeverityBadge, Skeleton, Spinner, StatusBadge, Toast } from "@/components/ui";
import { api, apiRequest, downloadAuthenticated, query } from "@/lib/api";
import { errorText, formatBytes, formatDate, VERIFICATION_LABELS } from "@/lib/format";
import { SEVERITIES, type Finding, type Report, type Scan, type Severity } from "@/lib/types";

const TERMINAL = ["completed", "failed", "cancelled"];

const SEVERITY_TONES: Record<Severity, string> = {
  Critical: "border-rose-100 bg-rose-50 text-rose-800",
  High: "border-orange-100 bg-orange-50 text-orange-800",
  Medium: "border-amber-100 bg-amber-50 text-amber-800",
  Low: "border-emerald-100 bg-emerald-50 text-emerald-800",
  Informational: "border-sky-100 bg-sky-50 text-sky-800",
};

function Meta({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
      <p className="text-xs font-medium uppercase tracking-wide text-slate-500">{label}</p>
      <p className={`mt-2 truncate text-sm text-slate-900 ${mono ? "font-mono text-xs" : "font-medium"}`}>{value}</p>
    </div>
  );
}

function SeverityStat({ severity, count }: { severity: Severity; count: number }) {
  return (
    <div className={`rounded-xl border p-4 shadow-sm ${SEVERITY_TONES[severity]}`}>
      <p className="text-xs font-semibold uppercase tracking-wide">{severity}</p>
      <p className="mt-2 text-3xl font-semibold tabular-nums">{count}</p>
      <p className="mt-1 text-xs opacity-75">scanner findings</p>
    </div>
  );
}

export default function ScanDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  const router = useRouter();
  const [scan, setScan] = useState<Scan | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [reports, setReports] = useState<Report[]>([]);
  const [toast, setToast] = useState<{ message: string; tone: "success" | "error" } | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);

  const loadScan = useCallback(async () => {
    try {
      const current = await api<Scan>(`/scans/${id}`);
      setScan(current);
      setError(null);
      return current;
    } catch (err) {
      setError(errorText(err));
      return null;
    }
  }, [id]);

  const loadAll = useCallback(async () => {
    const current = await loadScan();
    if (!current) return;
    const [resultFindings] = await Promise.all([
      api<Finding[]>(`/scans/${id}/findings${query({ page_size: 200 })}`).catch(() => []),
    ]);
    setFindings(resultFindings);
    apiRequest<Report[]>(`/reports${query({ page_size: 100 })}`)
      .then((response) => setReports(response.data.filter((report) => report.scan_id === id)))
      .catch(() => setReports([]));
  }, [id, loadScan]);

  useEffect(() => { void loadAll(); }, [loadAll]);

  useEffect(() => {
    if (!scan || TERMINAL.includes(scan.status)) return;
    const timer = setInterval(async () => {
      const current = await loadScan();
      if (current && TERMINAL.includes(current.status)) void loadAll();
    }, 5000);
    return () => clearInterval(timer);
  }, [scan, loadScan, loadAll]);

  async function run<T>(label: string, action: () => Promise<T>, success: string): Promise<T | undefined> {
    setBusy(label);
    try {
      const result = await action();
      setToast({ message: success, tone: "success" });
      return result;
    } catch (err) {
      setToast({ message: errorText(err), tone: "error" });
      return undefined;
    } finally {
      setBusy(null);
    }
  }

  async function startOrRetry() {
    const started = await run("start", () => api<Scan>(`/scans/${id}/start`, { method: "POST" }), "Static analysis queued.");
    if (started) await loadScan();
  }

  async function generateReport() {
    const report = await run("report", () => api<Report>(`/scans/${id}/reports`, { method: "POST" }), "PDF report generated.");
    if (report) setReports((list) => [report, ...list]);
  }

  async function deleteScan() {
    const result = await run("delete", () => api(`/scans/${id}`, { method: "DELETE" }), "Scan deleted.");
    setConfirmDelete(false);
    if (result !== undefined) router.replace("/scans");
  }

  if (error) return <Alert tone="error">{error}</Alert>;
  if (!scan) return <Skeleton className="h-64" />;

  const completed = scan.status === "completed";
  const inProgress = !TERMINAL.includes(scan.status);
  const providerProgress = scan.provider_progress == null
    ? null
    : Math.max(0, Math.min(100, scan.provider_progress));
  const fallbackCounts = findings.reduce<Partial<Record<Severity, number>>>((counts, finding) => {
    counts[finding.severity] = (counts[finding.severity] ?? 0) + 1;
    return counts;
  }, {});
  const severityCounts = scan.summary?.severity_counts ?? fallbackCounts;
  const totalFindings = scan.summary?.finding_count ?? findings.length;
  const categories = findings.reduce<Record<string, number>>((counts, finding) => {
    counts[finding.category] = (counts[finding.category] ?? 0) + 1;
    return counts;
  }, {});
  const topCategories = Object.entries(categories).sort((a, b) => b[1] - a[1]).slice(0, 5);
  const providerSummary = scan.provider_report_summary;

  return (
    <>
      <PageHeader
        title={scan.app_name ?? scan.package_name ?? "Android APK"}
        description={`${scan.original_filename} · uploaded ${formatDate(scan.created_at)}`}
        actions={
          <>
            {(scan.status === "failed" || scan.status === "uploaded") && (
              <button type="button" className="btn-primary" onClick={startOrRetry} disabled={!!busy}>
                {scan.status === "failed" ? "Retry scan" : "Start scan"}
              </button>
            )}
            {completed && (
              <>
                <Link href="/remediations" className="btn-secondary">AI recommendations</Link>
                <button type="button" className="btn-primary" onClick={generateReport} disabled={!!busy}>
                  {busy === "report" ? <Spinner label="Generating…" /> : "Generate PDF"}
                </button>
              </>
            )}
            <button type="button" className="btn-secondary" onClick={() => setConfirmDelete(true)} disabled={!!busy || scan.status === "running"}>
              Delete scan
            </button>
          </>
        }
      />

      <div className="space-y-6">
        {inProgress && (
          <section className="card p-5" aria-labelledby="status-heading">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 id="status-heading" className="text-base font-semibold text-slate-900">
                  {scan.status === "queued" ? "Waiting for static analysis" : providerProgress === 100 ? "Preparing scan results" : "Static analysis in progress"}
                </h2>
                <p className="mt-1 text-sm text-slate-600">{scan.status_message}</p>
              </div>
              <StatusBadge status={scan.status} />
            </div>
            <div className="mt-5 grid gap-3 sm:grid-cols-3">
              {["APK received", "GoMobSec static analysis", "Findings and report"].map((stage, index) => {
                const stageDone = index === 0;
                const stageActive =
                  (index === 1 && scan.status === "queued") ||
                  (index === 1 && scan.status === "running" && providerProgress !== 100) ||
                  (index === 2 && scan.status === "running" && providerProgress === 100);
                return (
                  <div key={stage} className={`rounded-lg border p-3 ${stageDone ? "border-emerald-200 bg-emerald-50" : stageActive ? "border-emerald-300 bg-white" : "border-slate-200 bg-slate-50"}`}>
                    <p className="text-xs font-medium text-slate-500">STEP {index + 1}</p>
                    <p className={`mt-1 text-sm font-semibold ${stageDone || stageActive ? "text-emerald-800" : "text-slate-500"}`}>{stage}</p>
                    <p className="mt-1 text-xs text-slate-500">{stageDone ? "Complete" : stageActive ? "In progress" : "Waiting"}</p>
                  </div>
                );
              })}
            </div>
            {scan.provider_status === "rate_limited" && (
              <div className="mt-4">
                <Alert tone="info">
                  GoMobSec’s hourly API limit was reached. AndroidSec is pausing provider requests and will resume automatically
                  {scan.provider_retry_at ? ` after ${new Date(scan.provider_retry_at).toLocaleTimeString()}` : " after the provider cooldown"}.
                </Alert>
              </div>
            )}
            {providerProgress !== null && (
              <div className="mt-5">
                <div className="mb-2 flex justify-between text-sm text-slate-600">
                  <span>{providerProgress === 100 ? "GoMobSec scan complete · saving findings" : "GoMobSec scan progress"}</span>
                  <span className="font-semibold tabular-nums">{providerProgress}%</span>
                </div>
                <div className="h-2.5 overflow-hidden rounded-full bg-slate-200" role="progressbar"
                  aria-valuenow={providerProgress} aria-valuemin={0} aria-valuemax={100}>
                  <div className="h-full rounded-full bg-emerald-500 transition-all" style={{ width: `${providerProgress}%` }} />
                </div>
              </div>
            )}
          </section>
        )}

        {scan.status === "failed" && (
          <section className="card p-5">
            <Alert tone="error">{scan.error_summary ?? "Static analysis failed."}</Alert>
            {scan.error_code === "not_configured" && (
              <p className="mt-3 text-sm text-slate-600">Configure GOMOBSEC_API_KEY in the backend environment, then retry.</p>
            )}
          </section>
        )}

        <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4" aria-label="APK metadata">
          <Meta label="Package" value={scan.package_name ?? "Not reported"} mono />
          <Meta label="Version" value={scan.version_name ?? providerSummary?.application?.version ?? "Not reported"} />
          <Meta label="File size" value={formatBytes(scan.size_bytes)} />
          <Meta label="Scan date" value={formatDate(scan.completed_at ?? scan.created_at)} />
          <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm sm:col-span-2 lg:col-span-4">
            <p className="text-xs font-medium uppercase tracking-wide text-slate-500">APK SHA-256</p>
            <p className="mt-2 break-all font-mono text-xs text-slate-700">{scan.sha256}</p>
          </div>
        </section>

        <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-950">
          <p className="font-semibold">Static analysis scope</p>
          <p className="mt-1 text-xs text-emerald-800">
            Results are automated APK inspection signals. AndroidSec did not install or run this app, perform device/runtime tests, or verify findings independently.
          </p>
        </div>

        {completed && (
          <>
            <section className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5" aria-label="Findings by severity">
              {SEVERITIES.map((severity) => (
                <SeverityStat key={severity} severity={severity} count={severityCounts[severity] ?? 0} />
              ))}
            </section>

            <div className="grid gap-5 lg:grid-cols-5">
              <section className="card p-5 lg:col-span-3" aria-labelledby="distribution-heading">
                <h2 id="distribution-heading" className="text-base font-semibold text-slate-900">Finding distribution</h2>
                <p className="mt-1 text-sm text-slate-500">{totalFindings} findings reported for this APK</p>
                {totalFindings > 0
                  ? <div className="mt-4"><SeverityChart counts={severityCounts} /></div>
                  : <EmptyState title="No findings reported" body="GoMobSec did not return any findings for this static scan." />}
              </section>
              <section className="card p-5 lg:col-span-2" aria-labelledby="category-heading">
                <h2 id="category-heading" className="text-base font-semibold text-slate-900">Finding categories</h2>
                <p className="mt-1 text-xs text-slate-500">Based on findings loaded for this scan</p>
                {topCategories.length === 0 ? (
                  <p className="mt-4 text-sm text-slate-600">Category data is not available.</p>
                ) : (
                  <ul className="mt-4 space-y-4">
                    {topCategories.map(([category, count]) => (
                      <li key={category}>
                        <div className="mb-1 flex justify-between gap-3 text-sm">
                          <span className="truncate text-slate-700">{category}</span>
                          <span className="font-semibold tabular-nums">{count}</span>
                        </div>
                        <div className="h-2 overflow-hidden rounded-full bg-slate-100">
                          <div className="h-full rounded-full bg-emerald-500" style={{ width: `${Math.min(100, (count / topCategories[0][1]) * 100)}%` }} />
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
              </section>
            </div>

            {providerSummary && (
              <section className="card p-5">
                <h2 className="text-base font-semibold text-slate-900">GoMobSec report coverage</h2>
                <p className="mt-1 text-sm text-slate-500">Provider-reported static inventory; this is not a dynamic or runtime test score.</p>
                <div className="mt-4 grid gap-4 sm:grid-cols-2">
                  {providerSummary.control_coverage?.total_controls !== undefined && (
                    <div className="rounded-lg bg-slate-50 p-4">
                      <p className="text-xs font-medium uppercase tracking-wide text-slate-500">Security controls reported</p>
                      <p className="mt-2 text-xl font-semibold text-slate-900">
                        {providerSummary.control_coverage.tested_controls ?? 0} / {providerSummary.control_coverage.total_controls}
                      </p>
                      <p className="mt-1 text-xs text-slate-500">Provider-reported coverage: {providerSummary.control_coverage.tested_percentage ?? "—"}%</p>
                    </div>
                  )}
                  {providerSummary.network_coverage?.discovered !== undefined && (
                    <div className="rounded-lg bg-slate-50 p-4">
                      <p className="text-xs font-medium uppercase tracking-wide text-slate-500">Network references found in APK</p>
                      <p className="mt-2 text-xl font-semibold text-slate-900">{providerSummary.network_coverage.discovered}</p>
                      <p className="mt-1 text-xs text-slate-500">Static inventory only; AndroidSec did not send traffic to these endpoints.</p>
                    </div>
                  )}
                </div>
              </section>
            )}

            <section className="card overflow-hidden" aria-labelledby="findings-heading">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-5 py-4">
                <div>
                  <h2 id="findings-heading" className="text-base font-semibold text-slate-900">Static findings <span className="text-slate-500">({totalFindings})</span></h2>
                  <p className="mt-1 text-sm text-slate-500">Review scanner findings before treating them as confirmed vulnerabilities.</p>
                </div>
                <Link href={`/findings?scan_id=${scan.id}`} className="btn-secondary">View all findings</Link>
              </div>
              {findings.length === 0 ? (
                <div className="p-5"><EmptyState title="No findings recorded" body="GoMobSec reported no findings for this APK." /></div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[700px]">
                    <thead className="bg-slate-50">
                      <tr><th className="th">Severity</th><th className="th">Finding</th><th className="th">Category</th><th className="th">Location</th><th className="th">Review</th></tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {findings.slice(0, 10).map((finding) => (
                        <tr key={finding.id} className="hover:bg-slate-50">
                          <td className="td"><SeverityBadge severity={finding.severity} /></td>
                          <td className="td"><Link href={`/findings/${finding.id}`} className="font-medium text-slate-900 hover:text-primary">{finding.title}</Link></td>
                          <td className="td">{finding.category}</td>
                          <td className="td max-w-56 truncate font-mono text-xs">{finding.provider_analysis?.location ?? finding.file_path ?? finding.component ?? finding.endpoint ?? "—"}</td>
                          <td className="td">{VERIFICATION_LABELS[finding.verification_status]}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </>
        )}

        <section className="card" aria-labelledby="reports-heading">
          <div className="border-b border-slate-200 px-5 py-4">
            <h2 id="reports-heading" className="text-base font-semibold text-slate-900">PDF reports</h2>
            <p className="mt-1 text-sm text-slate-500">Downloadable summaries of this static scan.</p>
          </div>
          {reports.length === 0 ? (
            <p className="p-5 text-sm text-slate-600">{completed ? "Generate a PDF report to save or share these results." : "A report is available after the scan completes."}</p>
          ) : (
            <ul className="divide-y divide-slate-100">
              {reports.map((report) => (
                <li key={report.id} className="flex items-center justify-between px-5 py-3 text-sm">
                  <span>{report.report_filename} <span className="text-slate-500">· {formatDate(report.created_at)}</span></span>
                  <button type="button" className="font-medium text-primary hover:underline"
                    onClick={() => downloadAuthenticated(`/reports/${report.id}/download`, report.report_filename).catch((err) => setToast({ message: errorText(err), tone: "error" }))}>
                    Download
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <ConfirmDialog open={confirmDelete} title="Delete this scan?"
        body="This removes the scan, its findings, reports and associated stored files. This cannot be undone."
        confirmLabel="Delete scan" busy={busy === "delete"} onCancel={() => setConfirmDelete(false)} onConfirm={deleteScan} />
      {toast && <Toast message={toast.message} tone={toast.tone} onClose={() => setToast(null)} />}
    </>
  );
}
