"use client";

import Link from "next/link";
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

      <div className="mb-5 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-950">
        <p className="font-semibold">AI-generated · advisory only</p>
        <p className="mt-1 text-xs text-amber-900">
          Recommendations use the selected finding, scanner evidence and provider validation notes. They are not proof that a finding is exploitable or fixed; review the source finding before acting.
        </p>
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
          <p className="text-sm text-slate-500">{meta?.total ?? items.length} generated recommendation(s)</p>
          {items.map((item) => (
            <article key={item.id} className="card overflow-hidden">
              <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-100 px-5 py-4">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    {item.finding_severity && <SeverityBadge severity={item.finding_severity} />}
                    {item.finding_category && <span className="text-xs text-slate-500">{item.finding_category}</span>}
                    {item.provider_validation_status && (
                      <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${
                        item.provider_validation_status.toUpperCase() === "FAIL"
                          ? "bg-amber-100 text-amber-900"
                          : "bg-slate-100 text-slate-700"
                      }`}>
                        Provider validation: {item.provider_validation_status}
                      </span>
                    )}
                  </div>
                  <h2 className="mt-2 text-base font-semibold text-slate-900">
                    <Link href={`/findings/${item.finding_id}`} className="hover:text-primary">{item.finding_title ?? "Finding"}</Link>
                  </h2>
                  <p className="mt-1 text-xs text-slate-500">
                    {item.scan_filename || "APK scan"} · generated {formatDate(item.generated_at)}
                  </p>
                </div>
                <Link href={`/findings/${item.finding_id}`} className="btn-secondary">Open finding</Link>
              </div>

              <div className="grid gap-5 p-5 lg:grid-cols-2">
                <div className="space-y-4">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900">Recommendation</h3>
                    <p className="mt-1 whitespace-pre-wrap text-sm text-slate-700">{item.summary}</p>
                  </div>
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900">Why it matters</h3>
                    <p className="mt-1 whitespace-pre-wrap text-sm text-slate-700">{item.why_it_matters}</p>
                  </div>
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900">Potential impact</h3>
                    <p className="mt-1 whitespace-pre-wrap text-sm text-slate-700">{item.potential_impact}</p>
                  </div>
                </div>

                <div className="space-y-4">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900">Recommended fixes</h3>
                    <ol className="mt-2 list-decimal space-y-2 pl-5 text-sm text-slate-700">
                      {item.recommended_fixes.map((fix, index) => <li key={`${index}-${fix}`}>{fix}</li>)}
                    </ol>
                  </div>
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900">How to verify</h3>
                    <ol className="mt-2 list-decimal space-y-2 pl-5 text-sm text-slate-700">
                      {item.verification_steps.map((step, index) => <li key={`${index}-${step}`}>{step}</li>)}
                    </ol>
                  </div>
                </div>
              </div>

              {item.provider_validation_note && (
                <details className="mx-5 mb-4 rounded-lg border border-slate-200 bg-slate-50 p-4">
                  <summary className="cursor-pointer text-sm font-medium text-slate-800">Scanner validation context</summary>
                  <p className="mt-2 whitespace-pre-wrap text-sm text-slate-600">{item.provider_validation_note}</p>
                </details>
              )}
              {item.code_example && (
                <div className="mx-5 mb-4">
                  <h3 className="text-sm font-semibold text-slate-900">Illustrative example</h3>
                  <pre className="mt-2 max-h-80 overflow-auto rounded-lg bg-slate-950 p-4 text-xs text-slate-100"><code>{item.code_example}</code></pre>
                </div>
              )}
              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-100 bg-slate-50 px-5 py-3 text-xs text-slate-500">
                <span>Limitations: {item.limitations}</span>
                <span className="shrink-0">{item.model_name}</span>
              </div>
            </article>
          ))}
          {meta && meta.total_pages > 1 && <Pagination page={meta.page} totalPages={meta.total_pages} onChange={setPage} />}
        </div>
      )}
    </>
  );
}
