"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { Alert, Badge, EmptyState, PageHeader, Pagination, SeverityBadge, Skeleton } from "@/components/ui";
import { apiRequest, query, type PageMeta } from "@/lib/api";
import { errorText, VERIFICATION_LABELS } from "@/lib/format";
import { SEVERITIES, type Finding, type Severity, type VerificationStatus } from "@/lib/types";

const SOURCES = ["GoMobSec", "MobSF", "JADX/manual", "Frida/manual", "Burp/manual"];
const VERIFICATIONS = Object.keys(VERIFICATION_LABELS) as VerificationStatus[];

function FindingsContent() {
  const params = useSearchParams();
  const scanId = params.get("scan_id") ?? "";
  const [findings, setFindings] = useState<Finding[] | null>(null);
  const [meta, setMeta] = useState<PageMeta | null>(null);
  const [page, setPage] = useState(1);
  const [severity, setSeverity] = useState<"" | Severity>("");
  const [source, setSource] = useState("");
  const [verification, setVerification] = useState<"" | VerificationStatus>("");
  const [category, setCategory] = useState("");
  const [appliedCategory, setAppliedCategory] = useState("");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setFindings(null);
    apiRequest<Finding[]>(`/findings${query({ page, page_size: 25, scan_id: scanId, severity, source, verification_status: verification, category: appliedCategory })}`)
      .then((res) => { setFindings(res.data); setMeta(res.meta as unknown as PageMeta); setError(null); })
      .catch((err) => setError(errorText(err)));
  }, [page, scanId, severity, source, verification, appliedCategory]);

  function resetPage<T>(setter: (v: T) => void) {
    return (value: T) => { setPage(1); setter(value); };
  }

  const filtersActive = severity || source || verification || appliedCategory;

  return (
    <>
      <PageHeader title="Findings" description="Normalised scanner findings. Filter by severity, source, category or review status."
        actions={scanId ? <Link href={`/scans/${scanId}`} className="btn-secondary">Back to scan</Link> : undefined} />

      <form className="mb-4 flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); setPage(1); setAppliedCategory(category.trim()); }}>
        <div>
          <label className="mb-1 block text-xs font-medium text-slate-600" htmlFor="f-sev">Severity</label>
          <select id="f-sev" className="field w-auto" value={severity} onChange={(e) => resetPage(setSeverity)(e.target.value as "" | Severity)}>
            <option value="">All</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </div>
        <div>
          <label className="mb-1 block text-xs font-medium text-slate-600" htmlFor="f-src">Source</label>
          <select id="f-src" className="field w-auto" value={source} onChange={(e) => resetPage(setSource)(e.target.value)}>
            <option value="">All</option>
            {SOURCES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </div>
        <div>
          <label className="mb-1 block text-xs font-medium text-slate-600" htmlFor="f-ver">Review status</label>
          <select id="f-ver" className="field w-auto" value={verification} onChange={(e) => resetPage(setVerification)(e.target.value as "" | VerificationStatus)}>
            <option value="">All</option>
            {VERIFICATIONS.map((v) => <option key={v} value={v}>{VERIFICATION_LABELS[v]}</option>)}
          </select>
        </div>
        <div>
          <label className="mb-1 block text-xs font-medium text-slate-600" htmlFor="f-cat">Category</label>
          <input id="f-cat" className="field w-48" placeholder="e.g. Network" value={category} maxLength={120} onChange={(e) => setCategory(e.target.value)} />
        </div>
        <button type="submit" className="btn-secondary">Apply category</button>
        {filtersActive && (
          <button type="button" className="text-sm font-medium text-primary hover:underline" onClick={() => {
            setSeverity(""); setSource(""); setVerification(""); setCategory(""); setAppliedCategory(""); setPage(1);
          }}>Clear filters</button>
        )}
      </form>

      {error && <Alert tone="error">{error}</Alert>}
      {!error && findings === null && <Skeleton className="h-64" />}
      {!error && findings && findings.length === 0 && (
        <EmptyState title={filtersActive ? "No findings match these filters" : "No findings yet"}
          body={filtersActive ? "Try clearing one of the filters." : "Findings appear after a scan completes."} />
      )}
      {findings && findings.length > 0 && (
        <div className="card overflow-x-auto">
          <table className="w-full min-w-[720px]">
            <thead className="border-b border-slate-200 bg-slate-50">
              <tr>
                <th className="th">Severity</th><th className="th">Title</th><th className="th">Category</th>
                <th className="th">Source</th><th className="th">Location</th><th className="th">Review</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {findings.map((f) => (
                <tr key={f.id} className="hover:bg-slate-50">
                  <td className="td"><SeverityBadge severity={f.severity} /></td>
                  <td className="td"><Link href={`/findings/${f.id}`} className="font-medium text-slate-900 hover:underline">{f.title}</Link></td>
                  <td className="td">{f.category}</td>
                  <td className="td">{f.source}</td>
                  <td className="td font-mono text-xs">{f.component ?? f.file_path ?? f.endpoint ?? "—"}</td>
                  <td className="td"><Badge className="bg-slate-50 text-slate-600 ring-slate-200">{VERIFICATION_LABELS[f.verification_status]}</Badge></td>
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

export default function FindingsPage() {
  return (
    <Suspense fallback={<Skeleton className="h-64" />}>
      <FindingsContent />
    </Suspense>
  );
}
