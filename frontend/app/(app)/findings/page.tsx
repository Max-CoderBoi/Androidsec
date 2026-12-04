"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { ArrowUpRight, Filter, RotateCcw, ShieldCheck } from "lucide-react";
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
  const totalFindings = meta?.total ?? findings?.length ?? 0;

  return (
    <>
      <PageHeader title="Findings" description="Normalised scanner findings. Filter by severity, source, category or review status."
        actions={scanId ? <Link href={`/scans/${scanId}`} className="btn-secondary">Back to scan</Link> : undefined} />

      <section className="relative mb-5 overflow-hidden rounded-3xl border border-indigo-200/20 bg-gradient-to-r from-slate-950 via-indigo-950 to-blue-950 p-5 text-white shadow-xl shadow-indigo-950/10 sm:p-6">
        <div aria-hidden="true" className="pointer-events-none absolute -right-10 -top-20 h-52 w-52 rounded-full bg-cyan-400/20 blur-3xl" />
        <div className="relative flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <span className="grid h-11 w-11 place-items-center rounded-xl bg-gradient-to-br from-rose-400 to-orange-400 text-slate-950 shadow-md">
              <ShieldCheck className="h-5 w-5" aria-hidden="true" />
            </span>
            <div>
              <p className="text-[10px] font-semibold uppercase tracking-[0.2em] text-cyan-200">Static analysis findings</p>
              <h2 className="mt-1 text-lg font-semibold">Review the signals that matter</h2>
            </div>
          </div>
          <div className="rounded-2xl border border-white/15 bg-white/10 px-4 py-2 text-right backdrop-blur-sm" aria-live="polite">
            <p className="text-2xl font-semibold tabular-nums">{totalFindings}</p>
            <p className="text-[10px] font-semibold uppercase tracking-wider text-indigo-100/70">matching findings</p>
          </div>
        </div>
      </section>

      <form className="mb-5 rounded-2xl border border-slate-200 bg-gradient-to-br from-white via-slate-50 to-indigo-50/70 p-4 shadow-sm sm:p-5" onSubmit={(e) => { e.preventDefault(); setPage(1); setAppliedCategory(category.trim()); }}>
        <div className="mb-4 flex items-center justify-between gap-3">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-900">
            <span className="grid h-8 w-8 place-items-center rounded-lg bg-indigo-100 text-indigo-700"><Filter className="h-4 w-4" aria-hidden="true" /></span>
            Refine findings
          </h2>
          {filtersActive && (
            <button type="button" className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold text-slate-600 transition hover:bg-white hover:text-indigo-700" onClick={() => {
              setSeverity(""); setSource(""); setVerification(""); setCategory(""); setAppliedCategory(""); setPage(1);
            }}>
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" /> Clear filters
            </button>
          )}
        </div>
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-[repeat(4,minmax(0,1fr))_auto]">
          <div>
            <label className="mb-1.5 block text-xs font-semibold text-slate-600" htmlFor="f-sev">Severity</label>
            <select id="f-sev" className="field bg-white" value={severity} onChange={(e) => resetPage(setSeverity)(e.target.value as "" | Severity)}>
              <option value="">All severities</option>
              {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </div>
          <div>
            <label className="mb-1.5 block text-xs font-semibold text-slate-600" htmlFor="f-src">Source</label>
            <select id="f-src" className="field bg-white" value={source} onChange={(e) => resetPage(setSource)(e.target.value)}>
              <option value="">All sources</option>
              {SOURCES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </div>
          <div>
            <label className="mb-1.5 block text-xs font-semibold text-slate-600" htmlFor="f-ver">Review status</label>
            <select id="f-ver" className="field bg-white" value={verification} onChange={(e) => resetPage(setVerification)(e.target.value as "" | VerificationStatus)}>
              <option value="">All statuses</option>
              {VERIFICATIONS.map((v) => <option key={v} value={v}>{VERIFICATION_LABELS[v]}</option>)}
            </select>
          </div>
          <div>
            <label className="mb-1.5 block text-xs font-semibold text-slate-600" htmlFor="f-cat">Category</label>
            <input id="f-cat" className="field bg-white" placeholder="e.g. Network" value={category} maxLength={120} onChange={(e) => setCategory(e.target.value)} />
          </div>
          <button type="submit" className="inline-flex min-h-10 items-center justify-center self-end rounded-xl bg-gradient-to-r from-indigo-600 to-violet-700 px-4 py-2 text-sm font-semibold text-white shadow-md shadow-indigo-200 transition hover:-translate-y-0.5 hover:brightness-110">Apply filters</button>
        </div>
      </form>

      {error && <Alert tone="error">{error}</Alert>}
      {!error && findings === null && <Skeleton className="h-64" />}
      {!error && findings && findings.length === 0 && (
        <EmptyState title={filtersActive ? "No findings match these filters" : "No findings yet"}
          body={filtersActive ? "Try clearing one of the filters." : "Findings appear after a scan completes."} />
      )}
      {findings && findings.length > 0 && (
        <div className="space-y-3">
          {findings.map((finding) => {
            const location = finding.component ?? finding.file_path ?? finding.endpoint ?? "Location not provided";
            const rail = finding.severity === "Critical"
              ? "from-fuchsia-600 to-rose-600"
              : finding.severity === "High"
                ? "from-rose-500 to-orange-500"
                : finding.severity === "Medium"
                  ? "from-amber-400 to-orange-400"
                  : finding.severity === "Low"
                    ? "from-cyan-400 to-blue-500"
                    : "from-slate-300 to-slate-500";
            return (
              <article key={finding.id} className="group relative overflow-hidden rounded-2xl border border-slate-200 bg-gradient-to-r from-white via-white to-indigo-50/60 shadow-sm transition hover:-translate-y-0.5 hover:border-indigo-200 hover:shadow-lg">
                <div className={`absolute inset-y-0 left-0 w-1.5 bg-gradient-to-b ${rail}`} />
                <div className="flex flex-col gap-4 p-4 pl-5 sm:flex-row sm:items-center sm:justify-between sm:p-5 sm:pl-6">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={finding.severity} />
                      <span className="rounded-full bg-indigo-50 px-2.5 py-1 text-xs font-medium text-indigo-800 ring-1 ring-indigo-100">{finding.category}</span>
                      <span className="rounded-full bg-slate-100 px-2.5 py-1 text-xs font-medium text-slate-700">{finding.source}</span>
                    </div>
                    <h2 className="mt-2.5 text-base font-semibold text-slate-900">
                      <Link href={`/findings/${finding.id}`} className="transition hover:text-indigo-700">{finding.title}</Link>
                    </h2>
                    <p className="mt-1 truncate font-mono text-xs text-slate-500" title={location}>{location}</p>
                  </div>
                  <div className="flex shrink-0 items-center justify-between gap-4 sm:justify-end">
                    <div>
                      <p className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400">Review</p>
                      <Badge className="bg-white text-slate-700 ring-slate-200">{VERIFICATION_LABELS[finding.verification_status]}</Badge>
                    </div>
                    <Link href={`/findings/${finding.id}`} aria-label={`View ${finding.title}`} className="grid h-10 w-10 place-items-center rounded-xl border border-indigo-100 bg-white text-indigo-700 shadow-sm transition group-hover:border-indigo-300 group-hover:bg-indigo-600 group-hover:text-white">
                      <ArrowUpRight className="h-4 w-4" aria-hidden="true" />
                    </Link>
                  </div>
                </div>
              </article>
            );
          })}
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
