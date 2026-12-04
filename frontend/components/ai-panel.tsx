"use client";

import { Bot, RefreshCw, Sparkles } from "lucide-react";
import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { Alert, Skeleton } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import type { Remediation } from "@/lib/types";

/** AI remediation panel. Advisory only: it never changes verification status. */
export function AiRemediationPanel({ findingId }: { findingId: string }) {
  const [remediation, setRemediation] = useState<Remediation | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [retryIn, setRetryIn] = useState<number>(0);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setRemediation(await api<Remediation | null>(`/findings/${findingId}/remediation`));
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err : null);
    } finally {
      setLoading(false);
    }
  }, [findingId]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (retryIn <= 0) return;
    const timer = setTimeout(() => setRetryIn((s) => s - 1), 1000);
    return () => clearTimeout(timer);
  }, [retryIn]);

  async function generate(regenerate: boolean) {
    setBusy(true);
    setError(null);
    try {
      const path = `/findings/${findingId}/remediation${regenerate ? "/regenerate" : ""}`;
      setRemediation(await api<Remediation>(path, { method: "POST" }));
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err);
        if (err.code === "rate_limited") setRetryIn(err.retryAfter ?? 30);
      } else {
        setError(new ApiError(0, "unknown", "The explanation could not be generated."));
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card p-5" aria-labelledby="ai-heading">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <Bot className="h-4 w-4 text-slate-500" aria-hidden="true" />
          <h2 id="ai-heading" className="text-sm font-semibold text-slate-900">AI remediation</h2>
          <span className="rounded bg-amber-50 px-2 py-0.5 text-xs font-medium text-amber-800 ring-1 ring-amber-200">AI-generated · advisory</span>
        </div>
        <div className="flex gap-2">
          {remediation ? (
            <button type="button" className="btn-secondary" onClick={() => generate(true)} disabled={busy || retryIn > 0}>
              <RefreshCw className="h-4 w-4" aria-hidden="true" /> Regenerate
            </button>
          ) : (
            <button type="button" className="btn-primary" onClick={() => generate(false)} disabled={busy || retryIn > 0}>
              <Sparkles className="h-4 w-4" aria-hidden="true" /> {busy ? "Generating…" : "Explain and suggest fix"}
            </button>
          )}
        </div>
      </div>

      <p className="mt-2 text-xs text-slate-500">
        Requested by you for this finding only. Output is not proof of exploitability and does not confirm the vulnerability.
        {" "}<Link href="/remediations" className="font-medium text-primary hover:underline">View all recommendations</Link>
      </p>

      <div className="mt-4 space-y-3">
        {loading && <Skeleton className="h-20 w-full" />}
        {error && (
          <Alert tone={error.code === "ai_not_configured" ? "info" : "error"}>
            {error.message}
            {retryIn > 0 && <span className="block text-xs">You can try again in {retryIn}s.</span>}
          </Alert>
        )}
        {!loading && !remediation && !error && (
          <p className="text-sm text-slate-600">No explanation has been generated for this finding yet.</p>
        )}
        {remediation && (
          <div className="space-y-4 text-sm text-slate-700">
            <div>
              <h3 className="font-semibold text-slate-900">Summary</h3>
              <p className="mt-1">{remediation.summary}</p>
            </div>
            <div>
              <h3 className="font-semibold text-slate-900">Why it matters</h3>
              <p className="mt-1">{remediation.why_it_matters}</p>
            </div>
            <div>
              <h3 className="font-semibold text-slate-900">Potential impact</h3>
              <p className="mt-1">{remediation.potential_impact}</p>
            </div>
            <div>
              <h3 className="font-semibold text-slate-900">Recommended fixes</h3>
              <ol className="ml-5 mt-1 list-decimal space-y-1">
                {remediation.recommended_fixes.map((fix) => <li key={fix}>{fix}</li>)}
              </ol>
            </div>
            <div>
              <h3 className="font-semibold text-slate-900">Verification steps</h3>
              <ol className="ml-5 mt-1 list-decimal space-y-1">
                {remediation.verification_steps.map((step) => <li key={step}>{step}</li>)}
              </ol>
            </div>
            {remediation.code_example && (
              <div>
                <h3 className="font-semibold text-slate-900">Illustrative secure example</h3>
                <pre className="mt-1 overflow-x-auto rounded-md bg-slate-900 p-3 text-xs text-slate-100"><code>{remediation.code_example}</code></pre>
              </div>
            )}
            <div className="border-t border-slate-200 pt-3 text-xs text-slate-500">
              <p>Limitations: {remediation.limitations}</p>
              <p className="mt-1">Model: <span className="font-mono">{remediation.model_name}</span> · Generated {new Date(remediation.generated_at).toLocaleString()}</p>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
