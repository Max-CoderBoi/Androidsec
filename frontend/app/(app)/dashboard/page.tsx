"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { Alert, EmptyState, PageHeader, Skeleton, StatusBadge } from "@/components/ui";
import { SeverityChart } from "@/components/severity-chart";
import { api } from "@/lib/api";
import { errorText, formatDate } from "@/lib/format";
import type { DashboardSummary } from "@/lib/types";

function Stat({ label, value, hint, tone = "slate", href }: {
  label: string; value: number; hint?: string; tone?: "blue" | "green" | "amber" | "red" | "purple" | "slate"; href?: string;
}) {
  const tones = {
    blue: "bg-sky-50 ring-sky-100",
    green: "bg-emerald-50 ring-emerald-100",
    amber: "bg-amber-50 ring-amber-100",
    red: "bg-rose-50 ring-rose-100",
    purple: "bg-violet-50 ring-violet-100",
    slate: "bg-white ring-slate-200",
  };
  const content = (
    <>
      <p className="text-xs font-medium uppercase tracking-wide text-slate-500">{label}</p>
      <p className="mt-2 text-3xl font-semibold tabular-nums text-slate-900">{value}</p>
      {hint && <p className="mt-1 text-xs text-slate-500">{hint}</p>}
    </>
  );
  return (
    href
      ? <Link href={href} className={`rounded-xl p-4 shadow-sm ring-1 transition hover:-translate-y-0.5 hover:shadow-md ${tones[tone]}`}>{content}</Link>
      : <div className={`rounded-xl p-4 shadow-sm ring-1 ${tones[tone]}`}>{content}</div>
  );
}

export default function DashboardPage() {
  const [data, setData] = useState<DashboardSummary | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api<DashboardSummary>("/dashboard/summary").then(setData).catch((err) => setError(errorText(err)));
  }, []);

  if (error) return <Alert tone="error">{error}</Alert>;
  if (!data) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-8 w-48" />
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">{[0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-24" />)}</div>
        <Skeleton className="h-64" />
      </div>
    );
  }

  const hasScans = data.total_scans > 0;
  const critical = data.severity_counts.Critical ?? 0;
  const hasFindings = Object.values(data.severity_counts).some((n) => (n ?? 0) > 0);

  return (
    <>
      <PageHeader title="Security overview" description="A clear view of your Android APK static-analysis results."
        actions={<Link href="/upload" className="btn-primary">New scan</Link>} />

      <div className="mb-5 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-950">
        <p className="font-semibold">Static APK analysis</p>
        <p className="mt-1 text-xs text-emerald-800">
          AndroidSec does not install or run the application and does not perform dynamic device testing or active server testing.
        </p>
      </div>

      <div className="space-y-6">
        <div className="grid grid-cols-2 gap-3 xl:grid-cols-5">
          <Stat label="Total scans" value={data.total_scans} tone="blue" />
          <Stat label="Completed" value={data.completed_scans} tone="green" />
          <Stat label="Open findings" value={data.open_findings} hint="Awaiting analyst review" tone="amber" />
          <Stat label="Critical findings" value={critical} tone="red" />
          <Stat label="AI recommendations" value={data.generated_remediations} tone="purple" href="/remediations" />
        </div>

        {!hasScans ? (
          <EmptyState title="No APK scans yet"
            body="Upload an APK you are authorised to assess. AndroidSec will request static analysis from GoMobSec."
            action={<Link href="/upload" className="btn-primary">Upload first APK</Link>} />
        ) : (
          <>
            <div className="grid gap-5 lg:grid-cols-5">
              <section className="card p-5 lg:col-span-3" aria-labelledby="sev-heading">
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <h2 id="sev-heading" className="text-base font-semibold text-slate-900">Severity distribution</h2>
                    <p className="mt-1 text-sm text-slate-500">Counts from saved GoMobSec findings</p>
                  </div>
                  {hasFindings && <Link href="/findings" className="text-sm font-medium text-primary hover:underline">Review findings</Link>}
                </div>
                {hasFindings
                  ? <div className="mt-4"><SeverityChart counts={data.severity_counts} /></div>
                  : <p className="mt-6 text-sm text-slate-600">No findings have been recorded yet.</p>}
              </section>
              <section className="card p-5 lg:col-span-2" aria-labelledby="cat-heading">
                <h2 id="cat-heading" className="text-base font-semibold text-slate-900">Most common categories</h2>
                <p className="mt-1 text-sm text-slate-500">Categories reported by the scanner</p>
                {data.top_categories.length === 0 ? (
                  <p className="mt-6 text-sm text-slate-600">No categories recorded yet.</p>
                ) : (
                  <ul className="mt-4 space-y-4">
                    {data.top_categories.map((category) => {
                      const max = data.top_categories[0]?.count || 1;
                      return (
                        <li key={category.category}>
                          <div className="mb-1 flex justify-between gap-3 text-sm">
                            <span className="truncate text-slate-700">{category.category}</span>
                            <span className="font-semibold tabular-nums text-slate-900">{category.count}</span>
                          </div>
                          <div className="h-2 overflow-hidden rounded-full bg-slate-100">
                            <div className="h-full rounded-full bg-emerald-500" style={{ width: `${Math.min(100, (category.count / max) * 100)}%` }} />
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </section>
            </div>

            <section className="card overflow-hidden" aria-labelledby="recent-heading">
              <div className="flex items-center justify-between border-b border-slate-200 px-5 py-4">
                <div>
                  <h2 id="recent-heading" className="text-base font-semibold text-slate-900">Recent scans</h2>
                  <p className="mt-1 text-sm text-slate-500">Latest APKs assessed in this workspace</p>
                </div>
                <Link href="/scans" className="text-sm font-medium text-primary hover:underline">View all</Link>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full min-w-[560px]">
                  <thead className="bg-slate-50"><tr><th className="th">APK</th><th className="th">Package</th><th className="th">Status</th><th className="th">Created</th></tr></thead>
                  <tbody className="divide-y divide-slate-100">
                    {data.recent_scans.map((scan) => (
                      <tr key={scan.id} className="hover:bg-slate-50">
                        <td className="td"><Link href={`/scans/${scan.id}`} className="font-medium text-slate-900 hover:text-primary">{scan.original_filename}</Link></td>
                        <td className="td font-mono text-xs">{scan.package_name ?? "—"}</td>
                        <td className="td"><StatusBadge status={scan.status} /></td>
                        <td className="td whitespace-nowrap">{formatDate(scan.created_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          </>
        )}
      </div>
    </>
  );
}
