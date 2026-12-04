"use client";

import { useEffect, useState } from "react";
import { Alert, EmptyState, PageHeader, Pagination, Skeleton, Toast } from "@/components/ui";
import { apiRequest, downloadAuthenticated, query, type PageMeta } from "@/lib/api";
import { errorText, formatBytes, formatDate } from "@/lib/format";
import type { Report } from "@/lib/types";

export default function ReportsPage() {
  const [reports, setReports] = useState<Report[] | null>(null);
  const [meta, setMeta] = useState<PageMeta | null>(null);
  const [page, setPage] = useState(1);
  const [error, setError] = useState<string | null>(null);
  const [toast, setToast] = useState<{ message: string; tone: "success" | "error" } | null>(null);

  useEffect(() => {
    setReports(null);
    apiRequest<Report[]>(`/reports${query({ page, page_size: 20 })}`)
      .then((res) => { setReports(res.data); setMeta(res.meta as unknown as PageMeta); })
      .catch((err) => setError(errorText(err)));
  }, [page]);

  async function download(report: Report) {
    try {
      await downloadAuthenticated(`/reports/${report.id}/download`, report.report_filename);
    } catch (err) {
      setToast({ message: errorText(err), tone: "error" });
    }
  }

  return (
    <>
      <PageHeader title="Reports" description="PDF reports generated from completed scans. Generate them from a scan's detail page." />
      {error && <Alert tone="error">{error}</Alert>}
      {!error && reports === null && <Skeleton className="h-48" />}
      {!error && reports && reports.length === 0 && (
        <EmptyState title="No reports yet" body="Open a completed scan and choose Generate PDF report." />
      )}
      {reports && reports.length > 0 && (
        <div className="card overflow-x-auto">
          <table className="w-full min-w-[560px]">
            <thead className="border-b border-slate-200 bg-slate-50">
              <tr><th className="th">File</th><th className="th">Size</th><th className="th">Created</th><th className="th"><span className="sr-only">Actions</span></th></tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {reports.map((r) => (
                <tr key={r.id}>
                  <td className="td font-medium text-slate-900">{r.report_filename}</td>
                  <td className="td">{formatBytes(r.size_bytes)}</td>
                  <td className="td">{formatDate(r.created_at)}</td>
                  <td className="td text-right">
                    <button type="button" className="font-medium text-primary hover:underline" onClick={() => download(r)}>Download</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {meta && <Pagination page={meta.page} totalPages={meta.total_pages} onChange={setPage} />}
        </div>
      )}
      {toast && <Toast message={toast.message} tone={toast.tone} onClose={() => setToast(null)} />}
    </>
  );
}
