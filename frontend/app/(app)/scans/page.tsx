"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { Alert, EmptyState, PageHeader, Pagination, Skeleton, StatusBadge } from "@/components/ui";
import { apiRequest, query, type PageMeta } from "@/lib/api";
import { errorText, formatDate } from "@/lib/format";
import type { Scan, ScanStatus } from "@/lib/types";

const STATUSES: ("" | ScanStatus)[] = ["", "uploaded", "queued", "running", "completed", "failed"];

export default function ScansPage() {
  const [scans, setScans] = useState<Scan[] | null>(null);
  const [meta, setMeta] = useState<PageMeta | null>(null);
  const [page, setPage] = useState(1);
  const [status, setStatus] = useState<"" | ScanStatus>("");
  const [search, setSearch] = useState("");
  const [applied, setApplied] = useState("");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setScans(null);
    apiRequest<Scan[]>(`/scans${query({ page, page_size: 20, status, q: applied })}`)
      .then((res) => { setScans(res.data); setMeta(res.meta as unknown as PageMeta); setError(null); })
      .catch((err) => setError(errorText(err)));
  }, [page, status, applied]);

  return (
    <>
      <PageHeader title="Scans" description="Static analysis jobs, newest first."
        actions={<Link href="/upload" className="btn-primary">New scan</Link>} />

      <form className="mb-4 flex flex-wrap gap-3" role="search" onSubmit={(e) => { e.preventDefault(); setPage(1); setApplied(search.trim()); }}>
        <label className="sr-only" htmlFor="scan-search">Search scans</label>
        <input id="scan-search" className="field max-w-xs" placeholder="Search file or package" value={search}
          onChange={(e) => setSearch(e.target.value)} />
        <button type="submit" className="btn-secondary">Search</button>
        <label className="sr-only" htmlFor="scan-status">Filter by status</label>
        <select id="scan-status" className="field w-auto" value={status} onChange={(e) => { setPage(1); setStatus(e.target.value as "" | ScanStatus); }}>
          {STATUSES.map((s) => <option key={s || "all"} value={s}>{s ? s.charAt(0).toUpperCase() + s.slice(1) : "All statuses"}</option>)}
        </select>
      </form>

      {error && <Alert tone="error">{error}</Alert>}
      {!error && scans === null && <Skeleton className="h-64" />}
      {!error && scans && scans.length === 0 && (
        <EmptyState title={applied || status ? "No scans match these filters" : "No scans yet"}
          body={applied || status ? "Clear the filters to see all scans." : "Upload an APK to start a GoMobSec analysis."}
          action={!applied && !status ? <Link href="/upload" className="btn-primary">Upload APK</Link> : undefined} />
      )}
      {scans && scans.length > 0 && (
        <div className="card overflow-x-auto">
          <table className="w-full min-w-[640px]">
            <thead className="border-b border-slate-200 bg-slate-50">
              <tr>
                <th className="th">File</th><th className="th">Package</th><th className="th">Status</th>
                <th className="th">Findings</th><th className="th">Created</th><th className="th"><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {scans.map((scan) => (
                <tr key={scan.id} className="hover:bg-slate-50">
                  <td className="td font-medium text-slate-900">{scan.original_filename}</td>
                  <td className="td font-mono text-xs">{scan.package_name ?? "—"}</td>
                  <td className="td"><StatusBadge status={scan.status} /></td>
                  <td className="td tabular-nums">{scan.status === "completed" ? scan.summary.finding_count : "—"}</td>
                  <td className="td whitespace-nowrap">{formatDate(scan.created_at)}</td>
                  <td className="td text-right"><Link href={`/scans/${scan.id}`} className="font-medium text-primary hover:underline">Open</Link></td>
                </tr>
              ))}
            </tbody>
          </table>
          {meta && <Pagination page={meta.page} totalPages={meta.total_pages} onChange={setPage} />}
        </div>
      )}
    </>
  );
}
