"use client";

import { CalendarDays, Download, FileText, HardDrive, Sparkles } from "lucide-react";
import { useEffect, useState } from "react";
import { Alert, EmptyState, PageHeader, Pagination, Skeleton, Spinner, Toast } from "@/components/ui";
import { apiRequest, downloadAuthenticated, query, type PageMeta } from "@/lib/api";
import { errorText, formatBytes, formatDate } from "@/lib/format";
import type { Report } from "@/lib/types";

export default function ReportsPage() {
  const [reports, setReports] = useState<Report[] | null>(null);
  const [meta, setMeta] = useState<PageMeta | null>(null);
  const [page, setPage] = useState(1);
  const [error, setError] = useState<string | null>(null);
  const [toast, setToast] = useState<{ message: string; tone: "success" | "error" } | null>(null);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);

  useEffect(() => {
    setReports(null);
    apiRequest<Report[]>(`/reports${query({ page, page_size: 20 })}`)
      .then((res) => { setReports(res.data); setMeta(res.meta as unknown as PageMeta); })
      .catch((err) => setError(errorText(err)));
  }, [page]);

  async function download(report: Report) {
    setDownloadingId(report.id);
    try {
      await downloadAuthenticated(`/reports/${report.id}/download`, report.report_filename);
      setToast({ message: "PDF download started.", tone: "success" });
    } catch (err) {
      setToast({ message: errorText(err), tone: "error" });
    } finally {
      setDownloadingId(null);
    }
  }

  return (
    <>
      <PageHeader title="Reports" description="PDF reports generated from completed scans. Generate them from a scan's detail page." />
      <section className="relative mb-6 overflow-hidden rounded-3xl border border-violet-200/20 bg-gradient-to-br from-slate-950 via-indigo-950 to-violet-950 p-5 text-white shadow-xl shadow-indigo-950/15 sm:p-6">
        <div aria-hidden="true" className="pointer-events-none absolute -right-10 -top-20 h-56 w-56 rounded-full bg-fuchsia-500/25 blur-3xl" />
        <div className="relative flex flex-wrap items-center justify-between gap-5">
          <div className="flex items-center gap-4">
            <span className="grid h-14 w-14 place-items-center rounded-2xl bg-gradient-to-br from-cyan-300 via-sky-400 to-violet-500 text-slate-950 shadow-lg shadow-cyan-950/30">
              <FileText className="h-7 w-7" aria-hidden="true" />
            </span>
            <div>
              <p className="flex items-center gap-2 text-[10px] font-semibold uppercase tracking-[0.2em] text-cyan-200">
                <Sparkles className="h-3.5 w-3.5" aria-hidden="true" /> Report vault
              </p>
              <h2 className="mt-1 text-lg font-semibold">Your scan reports, ready to download</h2>
              <p className="mt-1 text-sm text-indigo-100/70">PDF snapshots from completed APK analyses.</p>
            </div>
          </div>
          <div className="min-w-28 rounded-2xl border border-white/15 bg-white/10 px-4 py-3 text-center backdrop-blur-sm">
            <p className="text-2xl font-semibold tabular-nums text-white">{meta?.total ?? reports?.length ?? "—"}</p>
            <p className="text-[10px] font-semibold uppercase tracking-wider text-indigo-100/70">Available PDFs</p>
          </div>
        </div>
      </section>
      {error && <Alert tone="error">{error}</Alert>}
      {!error && reports === null && <Skeleton className="h-48" />}
      {!error && reports && reports.length === 0 && (
        <EmptyState title="No reports yet" body="Open a completed scan and choose Generate PDF report." />
      )}
      {reports && reports.length > 0 && (
        <div className="space-y-3">
          {reports.map((report) => (
            <article key={report.id} className="group rounded-2xl border border-indigo-100 bg-gradient-to-r from-white via-indigo-50/70 to-cyan-50/80 p-4 shadow-sm transition hover:-translate-y-0.5 hover:border-violet-200 hover:shadow-lg sm:p-5">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div className="flex min-w-0 items-center gap-4">
                  <span className="grid h-12 w-12 shrink-0 place-items-center rounded-2xl bg-gradient-to-br from-rose-500 via-fuchsia-600 to-violet-700 text-white shadow-md shadow-fuchsia-200">
                    <FileText className="h-6 w-6" aria-hidden="true" />
                  </span>
                  <div className="min-w-0">
                    <h2 className="truncate text-sm font-semibold text-slate-900 sm:text-base">{report.report_filename}</h2>
                    <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-slate-600">
                      <span className="inline-flex items-center gap-1.5 rounded-full bg-white/80 px-2.5 py-1 ring-1 ring-indigo-100">
                        <HardDrive className="h-3.5 w-3.5 text-indigo-600" aria-hidden="true" /> {formatBytes(report.size_bytes)}
                      </span>
                      <span className="inline-flex items-center gap-1.5 rounded-full bg-white/80 px-2.5 py-1 ring-1 ring-indigo-100">
                        <CalendarDays className="h-3.5 w-3.5 text-violet-600" aria-hidden="true" /> {formatDate(report.created_at)}
                      </span>
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  className="inline-flex min-w-36 items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-violet-600 to-indigo-700 px-4 py-2.5 text-sm font-semibold text-white shadow-md shadow-indigo-200 transition hover:-translate-y-0.5 hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-60"
                  onClick={() => download(report)}
                  disabled={downloadingId !== null}
                >
                  {downloadingId === report.id ? <Spinner label="Preparing PDF…" /> : <><Download className="h-4 w-4" aria-hidden="true" /> Download PDF</>}
                </button>
              </div>
            </article>
          ))}
          {meta && <Pagination page={meta.page} totalPages={meta.total_pages} onChange={setPage} />}
        </div>
      )}
      {toast && <Toast message={toast.message} tone={toast.tone} onClose={() => setToast(null)} />}
    </>
  );
}
