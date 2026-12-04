"use client";

import Link from "next/link";
import { ArrowUpRight, BadgeCheck, Lightbulb, Sparkles } from "lucide-react";
import { useEffect, useState } from "react";
import { Alert, EmptyState, PageHeader, Pagination, SeverityBadge, Skeleton } from "@/components/ui";
import { apiRequest, query, type PageMeta } from "@/lib/api";
import { errorText, formatDate } from "@/lib/format";
import type { Remediation } from "@/lib/types";

export default function RemediationsPage() {
  const [items, setItems] = useState<Remediation[] | null>(null);
  const [meta, setMeta] = useState<PageMeta | null>(null);
  const [page, setPage] = useState(1);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setItems(null);
    apiRequest<Remediation[]>(`/remediations${query({ page, page_size: 10 })}`)
      .then((response) => {
        setItems(response.data);
        setMeta(response.meta as unknown as PageMeta);
        setError(null);
      })
      .catch((err) => setError(errorText(err)));
  }, [page]);

  return (
    <>
      <PageHeader
        title="AI recommendations"
        description="Review advisory, finding-specific fixes generated from GoMobSec static-analysis context."
        actions={<Link href="/findings" className="btn-primary">Browse findings</Link>}
      />

      <div className="relative mb-6 overflow-hidden rounded-2xl border border-amber-200 bg-gradient-to-r from-amber-50 via-orange-50 to-rose-50 p-4 shadow-sm sm:p-5">
        <div aria-hidden="true" className="pointer-events-none absolute -right-8 -top-12 h-36 w-36 rounded-full bg-amber-300/25 blur-3xl" />
        <div className="relative flex items-start gap-3">
          <span className="grid h-10 w-10 shrink-0 place-items-center rounded-xl bg-gradient-to-br from-amber-400 to-orange-500 text-white shadow-md shadow-orange-200">
            <Lightbulb className="h-5 w-5" aria-hidden="true" />
          </span>
          <div>
            <p className="font-semibold text-amber-950">AI-generated guidance · advisory only</p>
            <p className="mt-1 max-w-4xl text-xs leading-5 text-amber-900">
              Recommendations use finding evidence and provider validation context. They are not proof that a finding is exploitable or fixed; review the source finding before acting.
            </p>
          </div>
        </div>
      </div>

      {error && <Alert tone="error">{error}</Alert>}
      {!error && items === null && <div className="space-y-4"><Skeleton className="h-52" /><Skeleton className="h-52" /></div>}
      {!error && items?.length === 0 && (
        <EmptyState
          title="No AI recommendations yet"
          body="Open a finding and choose “Explain and suggest fix” to generate a contextual recommendation."
          action={<Link href="/findings" className="btn-primary">Choose a finding</Link>}
        />
      )}

      {items && items.length > 0 && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className="text-sm font-medium text-slate-600">
              <span className="mr-2 inline-flex h-7 min-w-7 items-center justify-center rounded-full bg-violet-100 px-2 text-xs font-bold text-violet-800">{meta?.total ?? items.length}</span>
              generated recommendation(s)
            </p>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-200 bg-emerald-50 px-3 py-1 text-xs font-semibold text-emerald-800">
              <BadgeCheck className="h-3.5 w-3.5" aria-hidden="true" /> Grounded in scan context
            </span>
          </div>
          {items.map((item) => (
            <article key={item.id} className="overflow-hidden rounded-3xl border border-indigo-100 bg-gradient-to-br from-white via-indigo-50/60 to-cyan-50/70 shadow-lg shadow-indigo-950/5">
              <div className="relative overflow-hidden border-b border-white/10 bg-gradient-to-r from-slate-950 via-indigo-950 to-violet-950 px-5 py-5 text-white sm:px-6">
                <div aria-hidden="true" className="pointer-events-none absolute -right-8 -top-16 h-40 w-40 rounded-full bg-fuchsia-400/20 blur-3xl" />
                <div className="relative flex flex-wrap items-start justify-between gap-4">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      {item.finding_severity && <SeverityBadge severity={item.finding_severity} />}
                      {item.finding_category && <span className="rounded-full border border-white/15 bg-white/10 px-2.5 py-1 text-xs text-indigo-100">{item.finding_category}</span>}
                      {item.provider_validation_status && (
                        <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${
                          item.provider_validation_status.toUpperCase() === "FAIL"
                            ? "bg-amber-300 text-amber-950"
                            : "bg-white/15 text-white"
                        }`}>
                          Provider validation: {item.provider_validation_status}
                        </span>
                      )}
                    </div>
                    <h2 className="mt-3 text-lg font-semibold text-white">
                      <Link href={`/findings/${item.finding_id}`} className="transition hover:text-cyan-200">{item.finding_title ?? "Finding"}</Link>
                    </h2>
                    <p className="mt-1 text-xs text-indigo-100/70">
                      {item.scan_filename || "APK scan"} · generated {formatDate(item.generated_at)}
                    </p>
                  </div>
                  <Link href={`/findings/${item.finding_id}`} className="inline-flex items-center gap-2 rounded-xl border border-white/20 bg-white/10 px-3.5 py-2 text-sm font-semibold text-white shadow-sm backdrop-blur transition hover:bg-white/20">
                    Open finding <ArrowUpRight className="h-4 w-4" aria-hidden="true" />
                  </Link>
                </div>
              </div>

              <div className="grid gap-5 p-5 lg:grid-cols-2 sm:p-6">
                <div className="space-y-4">
                  <section className="rounded-2xl border border-sky-200 bg-gradient-to-br from-sky-50 to-cyan-50 p-4">
                    <div className="flex items-center gap-2 text-sky-900">
                      <Sparkles className="h-4 w-4" aria-hidden="true" />
                      <h3 className="text-sm font-semibold">Recommendation</h3>
                    </div>
                    <p className="mt-2 whitespace-pre-wrap text-sm leading-6 text-sky-950">{item.summary}</p>
                  </section>
                  <section className="rounded-2xl border border-amber-200 bg-gradient-to-br from-amber-50 to-orange-50 p-4">
                    <h3 className="text-sm font-semibold text-amber-950">Why it matters</h3>
                    <p className="mt-2 whitespace-pre-wrap text-sm leading-6 text-amber-950/85">{item.why_it_matters}</p>
                  </section>
                  <section className="rounded-2xl border border-rose-200 bg-gradient-to-br from-rose-50 to-pink-50 p-4">
                    <h3 className="text-sm font-semibold text-rose-950">Potential impact</h3>
                    <p className="mt-2 whitespace-pre-wrap text-sm leading-6 text-rose-950/85">{item.potential_impact}</p>
                  </section>
                </div>

                <div className="space-y-4">
                  <section className="rounded-2xl border border-emerald-200 bg-gradient-to-br from-emerald-50 to-teal-50 p-4">
                    <h3 className="text-sm font-semibold text-emerald-950">Recommended fixes</h3>
                    <ol className="mt-3 space-y-2.5">
                      {item.recommended_fixes.map((fix, index) => (
                        <li key={`${index}-${fix}`} className="flex gap-3 rounded-xl border border-white/80 bg-white/65 p-3 text-sm leading-5 text-emerald-950">
                          <span className="grid h-6 w-6 shrink-0 place-items-center rounded-lg bg-emerald-600 text-xs font-bold text-white">{index + 1}</span>
                          <span>{fix}</span>
                        </li>
                      ))}
                    </ol>
                  </section>
                  <section className="rounded-2xl border border-violet-200 bg-gradient-to-br from-violet-50 to-indigo-50 p-4">
                    <h3 className="text-sm font-semibold text-violet-950">How to verify</h3>
                    <ol className="mt-3 space-y-2.5">
                      {item.verification_steps.map((step, index) => (
                        <li key={`${index}-${step}`} className="flex gap-3 rounded-xl border border-white/80 bg-white/65 p-3 text-sm leading-5 text-violet-950">
                          <span className="grid h-6 w-6 shrink-0 place-items-center rounded-lg bg-violet-600 text-xs font-bold text-white">{index + 1}</span>
                          <span>{step}</span>
                        </li>
                      ))}
                    </ol>
                  </section>
                </div>
              </div>

              {item.provider_validation_note && (
                <details className="mx-5 mb-4 rounded-2xl border border-indigo-200 bg-gradient-to-r from-indigo-50 to-blue-50 p-4 sm:mx-6">
                  <summary className="cursor-pointer text-sm font-semibold text-indigo-950">Scanner validation context</summary>
                  <p className="mt-2 whitespace-pre-wrap text-sm leading-6 text-indigo-900">{item.provider_validation_note}</p>
                </details>
              )}
              {item.code_example && (
                <div className="mx-5 mb-5 rounded-2xl border border-slate-700 bg-slate-950 p-4 shadow-inner sm:mx-6">
                  <h3 className="flex items-center gap-2 text-sm font-semibold text-cyan-200"><Lightbulb className="h-4 w-4" aria-hidden="true" /> Illustrative example</h3>
                  <pre className="mt-3 max-h-80 overflow-auto rounded-xl border border-white/10 bg-black/30 p-4 text-xs leading-5 text-slate-100"><code>{item.code_example}</code></pre>
                </div>
              )}
              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-indigo-100 bg-gradient-to-r from-indigo-50 via-white to-cyan-50 px-5 py-3 text-xs text-slate-600 sm:px-6">
                <span className="max-w-3xl"><span className="font-semibold text-indigo-900">Limitations:</span> {item.limitations}</span>
                <span className="shrink-0 rounded-full bg-violet-100 px-3 py-1 font-mono text-violet-900">{item.model_name}</span>
              </div>
            </article>
          ))}
          {meta && meta.total_pages > 1 && <Pagination page={meta.page} totalPages={meta.total_pages} onChange={setPage} />}
        </div>
      )}
    </>
  );
}
