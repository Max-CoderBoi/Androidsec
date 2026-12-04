"use client";

import Link from "next/link";
import { use, useEffect, useState } from "react";
import { AiRemediationPanel } from "@/components/ai-panel";
import { Alert, Badge, PageHeader, SeverityBadge, Skeleton, Toast } from "@/components/ui";
import { api } from "@/lib/api";
import { errorText, formatDate, VERIFICATION_LABELS } from "@/lib/format";
import { type Finding, type VerificationStatus } from "@/lib/types";

const VERIFICATION_OPTIONS: VerificationStatus[] = ["unreviewed", "needs_review", "confirmed", "false_positive"];

export default function FindingDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  const [finding, setFinding] = useState<Finding | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState<VerificationStatus>("unreviewed");
  const [note, setNote] = useState("");
  const [saving, setSaving] = useState(false);
  const [toast, setToast] = useState<{ message: string; tone: "success" | "error" } | null>(null);

  useEffect(() => {
    api<Finding>(`/findings/${id}`)
      .then((f) => { setFinding(f); setStatus(f.verification_status); setNote(f.verification_note ?? ""); })
      .catch((err) => setError(errorText(err)));
  }, [id]);

  async function saveVerification() {
    setSaving(true);
    try {
      const updated = await api<Finding>(`/findings/${id}/verification`, { method: "PATCH", json: { status, note } });
      setFinding((prev) => (prev ? { ...prev, ...updated } : updated));
      setToast({ message: "Review status saved.", tone: "success" });
    } catch (err) {
      setToast({ message: errorText(err), tone: "error" });
    } finally {
      setSaving(false);
    }
  }

  if (error) return <Alert tone="error">{error}</Alert>;
  if (!finding) return <Skeleton className="h-64" />;

  return (
    <>
      <PageHeader title={finding.title} description={`${finding.category} · ${finding.source} · detected ${formatDate(finding.created_at)}`}
        actions={<Link href={`/scans/${finding.scan_id}`} className="btn-secondary">Back to scan</Link>} />

      <div className="grid gap-6 lg:grid-cols-3">
        <div className="space-y-6 lg:col-span-2">
          <section className="card space-y-4 p-5" aria-labelledby="desc-heading">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={finding.severity} />
              <Badge className="bg-slate-50 text-slate-600 ring-slate-200">{VERIFICATION_LABELS[finding.verification_status]}</Badge>
            </div>
            <div>
              <h2 id="desc-heading" className="text-sm font-semibold text-slate-900">Description</h2>
              <p className="mt-1 whitespace-pre-wrap text-sm text-slate-700">{finding.description || "No description provided by the scanner."}</p>
            </div>
            {finding.recommendation && (
              <div>
                <h2 className="text-sm font-semibold text-slate-900">Scanner recommendation</h2>
                <p className="mt-1 whitespace-pre-wrap text-sm text-slate-700">{finding.recommendation}</p>
              </div>
            )}
            {finding.reference && (
              <div>
                <h2 className="text-sm font-semibold text-slate-900">Scanner reference</h2>
                <p className="mt-1 text-sm text-slate-700">{finding.reference}</p>
              </div>
            )}
            <div>
              <h2 className="text-sm font-semibold text-slate-900">Scanner evidence</h2>
              <p className="mt-1 text-sm text-slate-700">{finding.evidence_summary || "No summary recorded."}</p>
              {((finding.provider_ref ?? finding.mobsf_ref)?.section || (finding.provider_ref ?? finding.mobsf_ref)?.rule_id) && (
                <p className="mt-1 text-xs text-slate-500">
                  {finding.source} reference: {(finding.provider_ref ?? finding.mobsf_ref)?.section ?? ""}
                  {(finding.provider_ref ?? finding.mobsf_ref)?.rule_id ? ` · rule ${(finding.provider_ref ?? finding.mobsf_ref)?.rule_id}` : ""}
                </p>
              )}
            </div>
          </section>

          <section className="card p-5" aria-labelledby="loc-heading">
            <h2 id="loc-heading" className="text-sm font-semibold text-slate-900">Location and mapping</h2>
            <dl className="mt-3 grid gap-3 text-sm sm:grid-cols-2">
              <div><dt className="text-xs uppercase text-slate-500">Component</dt><dd className="font-mono text-xs">{finding.component ?? "—"}</dd></div>
              <div><dt className="text-xs uppercase text-slate-500">File / location</dt><dd className="break-all font-mono text-xs">{finding.provider_analysis?.location ?? finding.file_path ?? "—"}</dd></div>
              <div><dt className="text-xs uppercase text-slate-500">Endpoint</dt><dd className="font-mono text-xs">{finding.endpoint ?? "—"}</dd></div>
              <div><dt className="text-xs uppercase text-slate-500">MASVS category</dt><dd>{finding.masvs_category ?? "Not mapped by scanner"}</dd></div>
              <div><dt className="text-xs uppercase text-slate-500">CWE</dt><dd>{finding.cwe ?? "Not provided"}</dd></div>
              <div><dt className="text-xs uppercase text-slate-500">CVSS score</dt><dd>{finding.cvss_score ?? "Not provided"}</dd></div>
              <div><dt className="text-xs uppercase text-slate-500">OWASP Mobile</dt><dd>{finding.owasp_mobile ?? "Not provided"}</dd></div>
            </dl>
          </section>

          {finding.provider_analysis && (
            <section className="card p-5" aria-labelledby="provider-review-heading">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 id="provider-review-heading" className="text-sm font-semibold text-slate-900">GoMobSec assessment context</h2>
                <div className="flex flex-wrap gap-2">
                  {finding.provider_analysis.module && <Badge className="bg-slate-50 text-slate-700 ring-slate-200">{finding.provider_analysis.module}</Badge>}
                  {finding.provider_analysis.agent_validation_status && (
                    <Badge className={finding.provider_analysis.agent_validation_status.toUpperCase() === "FAIL"
                      ? "bg-amber-50 text-amber-900 ring-amber-200"
                      : "bg-slate-50 text-slate-700 ring-slate-200"}>
                      Provider validation: {finding.provider_analysis.agent_validation_status}
                    </Badge>
                  )}
                </div>
              </div>
              <p className="mt-1 text-xs text-slate-500">Scanner-generated context is unverified and is shown to explain the basis of AI recommendations.</p>
              {finding.provider_analysis.agent_validation_note && (
                <p className="mt-3 rounded-md bg-amber-50 p-3 text-sm text-amber-950">{finding.provider_analysis.agent_validation_note}</p>
              )}
              {finding.provider_analysis.ai_analysis && (
                <details className="mt-3">
                  <summary className="cursor-pointer text-sm font-medium text-slate-700">View GoMobSec analysis notes</summary>
                  <p className="mt-2 whitespace-pre-wrap text-sm text-slate-700">{finding.provider_analysis.ai_analysis}</p>
                </details>
              )}
              {finding.provider_analysis.ai_reason && (
                <p className="mt-3 text-sm text-slate-600"><span className="font-medium text-slate-800">Detection rationale: </span>{finding.provider_analysis.ai_reason}</p>
              )}
              {finding.provider_analysis.agent_validation_issues && finding.provider_analysis.agent_validation_issues.length > 0 && (
                <ul className="mt-3 list-disc space-y-1 pl-5 text-sm text-slate-700">
                  {finding.provider_analysis.agent_validation_issues.map((issue, index) => <li key={`${index}-${issue}`}>{issue}</li>)}
                </ul>
              )}
            </section>
          )}

          {finding.related_correlations && finding.related_correlations.length > 0 && (
            <section className="card p-5" aria-labelledby="rel-heading">
              <h2 id="rel-heading" className="text-sm font-semibold text-slate-900">Related correlations</h2>
              <ul className="mt-3 space-y-2 text-sm">
                {finding.related_correlations.map((c) => (
                  <li key={c.id} className="rounded-md bg-slate-50 p-3">
                    <span className="font-medium">{c.rule_title}</span> <span className="text-xs text-slate-500">· {c.status}</span>
                    <p className="mt-1 text-slate-700">{c.match_reason}</p>
                  </li>
                ))}
              </ul>
            </section>
          )}

          <AiRemediationPanel findingId={finding.id} />
        </div>

        <aside className="card h-fit space-y-4 p-5" aria-labelledby="verify-heading">
          <div>
            <h2 id="verify-heading" className="text-sm font-semibold text-slate-900">Analyst review</h2>
            <p className="mt-1 text-xs text-slate-500">Only an analyst can change this status. Correlations and AI output never change it automatically.</p>
          </div>
          <div>
            <label htmlFor="v-status" className="mb-1 block text-sm font-medium text-slate-700">Status</label>
            <select id="v-status" className="field" value={status} onChange={(e) => setStatus(e.target.value as VerificationStatus)}>
              {VERIFICATION_OPTIONS.map((v) => <option key={v} value={v}>{VERIFICATION_LABELS[v]}</option>)}
            </select>
          </div>
          <div>
            <label htmlFor="v-note" className="mb-1 block text-sm font-medium text-slate-700">Review note</label>
            <textarea id="v-note" className="field min-h-[96px]" maxLength={1000} value={note} onChange={(e) => setNote(e.target.value)} />
          </div>
          <button type="button" className="btn-primary w-full" onClick={saveVerification} disabled={saving}>
            {saving ? "Saving…" : "Save review"}
          </button>
        </aside>
      </div>
      {toast && <Toast message={toast.message} tone={toast.tone} onClose={() => setToast(null)} />}
    </>
  );
}
