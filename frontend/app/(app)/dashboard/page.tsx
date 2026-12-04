"use client";

import Link from "next/link";
import { Activity, ArrowUpRight, CheckCircle2, ClipboardList, Network, Plus, ShieldAlert, ShieldCheck, Sparkles, type LucideIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { Alert, EmptyState, Skeleton, StatusBadge } from "@/components/ui";
import { SeverityChart } from "@/components/severity-chart";
import { api } from "@/lib/api";
import { errorText, formatDate } from "@/lib/format";
import type { DashboardSummary } from "@/lib/types";

function Stat({ label, value, hint, tone, Icon, href }: {
  label: string; value: number; hint?: string; tone: "blue" | "green" | "amber" | "red" | "purple"; Icon: LucideIcon; href?: string;
}) {
  const tones = {
    blue: { surface: "from-sky-600 via-blue-700 to-indigo-800", label: "text-sky-100", hint: "text-sky-100/80" },
    green: { surface: "from-emerald-600 via-teal-700 to-cyan-800", label: "text-emerald-100", hint: "text-emerald-100/80" },
    amber: { surface: "from-amber-600 via-orange-600 to-rose-700", label: "text-amber-100", hint: "text-amber-100/80" },
    red: { surface: "from-rose-600 via-red-700 to-fuchsia-800", label: "text-rose-100", hint: "text-rose-100/80" },
    purple: { surface: "from-violet-600 via-indigo-700 to-blue-800", label: "text-violet-100", hint: "text-violet-100/80" },
  };
  const colors = tones[tone];
  const cardClass = "group relative isolate min-h-[148px] overflow-hidden rounded-3xl border border-white/20 bg-gradient-to-br p-5 text-white shadow-lg shadow-slate-950/10 transition duration-300";
  const content = (
    <div className="relative flex h-full items-start justify-between gap-3">
      <div>
        <p className={`text-xs font-semibold uppercase tracking-[0.16em] ${colors.label}`}>{label}</p>
        <p className="mt-3 text-4xl font-semibold tabular-nums tracking-tight text-white">{value}</p>
        {hint && <p className={`mt-1 text-xs ${colors.hint}`}>{hint}</p>}
      </div>
      <span className="rounded-2xl border border-white/20 bg-white/15 p-3 text-white shadow-inner backdrop-blur-sm">
        <Icon className="h-5 w-5" aria-hidden="true" />
      </span>
    </div>
  );
  const decoration = <span aria-hidden="true" className="pointer-events-none absolute -right-8 -top-10 h-32 w-32 rounded-full bg-white/15 blur-2xl transition duration-500 group-hover:scale-150" />;
  return (
    href
      ? <Link href={href} className={`${cardClass} ${colors.surface} hover:-translate-y-1 hover:shadow-2xl`}>{decoration}{content}</Link>
      : <div className={`${cardClass} ${colors.surface}`}>{decoration}{content}</div>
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
      <section className="relative isolate mt-4 mb-5 overflow-hidden rounded-[1.75rem] bg-gradient-to-br from-slate-950 via-indigo-950 to-slate-900 px-5 py-5 text-white shadow-2xl shadow-indigo-950/20 sm:px-7 sm:py-6">
        <div aria-hidden="true" className="pointer-events-none absolute -right-12 -top-32 h-80 w-80 rounded-full bg-fuchsia-500/25 blur-3xl" />
        <div aria-hidden="true" className="pointer-events-none absolute -bottom-40 right-1/3 h-72 w-72 rounded-full bg-cyan-400/20 blur-3xl" />
        <div aria-hidden="true" className="absolute right-10 top-1/2 hidden -translate-y-1/2 xl:block">
          <div className="relative grid h-36 w-36 place-items-center rounded-full border border-white/15 bg-white/5 shadow-[0_0_70px_rgba(34,211,238,0.12)] backdrop-blur-sm">
            <div className="absolute inset-4 rounded-full border border-dashed border-cyan-200/20" />
            <div className="absolute inset-8 rounded-full border border-white/10" />
            <div className="grid h-16 w-16 place-items-center rounded-2xl bg-gradient-to-br from-cyan-300 via-blue-400 to-violet-500 shadow-lg shadow-cyan-500/30">
              <ShieldCheck className="h-8 w-8 text-slate-950" />
            </div>
          </div>
        </div>
        <div className="relative z-10 flex flex-col justify-between gap-4 md:flex-row md:items-center">
          <div>
            <div className="inline-flex items-center gap-2 rounded-full border border-cyan-200/20 bg-white/10 px-3 py-1 text-[10px] font-semibold uppercase tracking-[0.18em] text-cyan-100 backdrop-blur-sm">
              <Sparkles className="h-3.5 w-3.5" aria-hidden="true" /> AndroidSec / Threat intelligence
            </div>
            <h1 className="mt-3 text-2xl font-semibold tracking-tight sm:text-3xl">Security overview</h1>
            <p className="mt-1 max-w-xl text-sm text-indigo-100/80">
              Your APK scans, finding severity, and remediation work — all in one place.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Link href="/graph" className="inline-flex items-center justify-center gap-2 rounded-xl border border-white/20 bg-white/10 px-4 py-2.5 text-sm font-semibold text-white shadow-sm backdrop-blur-sm transition hover:bg-white/20">
              <Network className="h-4 w-4" aria-hidden="true" /> Security graph
            </Link>
            <Link href="/upload" className="inline-flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-300 via-sky-300 to-violet-300 px-4 py-2.5 text-sm font-bold text-slate-950 shadow-lg shadow-cyan-950/30 transition hover:-translate-y-0.5 hover:brightness-110">
              <Plus className="h-4 w-4" aria-hidden="true" /> New scan <ArrowUpRight className="h-4 w-4" aria-hidden="true" />
            </Link>
          </div>
        </div>
      </section>

      <div className="space-y-6">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-5">
          <Stat label="Total scans" value={data.total_scans} tone="blue" Icon={Activity} />
          <Stat label="Completed" value={data.completed_scans} tone="green" Icon={CheckCircle2} />
          <Stat label="Open findings" value={data.open_findings} hint="Awaiting analyst review" tone="amber" Icon={ClipboardList} />
          <Stat label="Critical findings" value={critical} tone="red" Icon={ShieldAlert} />
          <Stat label="AI recommendations" value={data.generated_remediations} tone="purple" Icon={Sparkles} href="/remediations" />
        </div>

        {!hasScans ? (
          <EmptyState title="No APK scans yet"
            body="Upload an APK you are authorised to assess. AndroidSec will request static analysis from GoMobSec."
            action={<Link href="/upload" className="btn-primary">Upload first APK</Link>} />
        ) : (
          <>
            <div className="grid gap-5 lg:grid-cols-5">
              <section className="relative isolate overflow-hidden rounded-3xl border border-indigo-300/15 bg-gradient-to-br from-slate-950 via-indigo-950 to-violet-950 p-5 text-white shadow-xl shadow-indigo-950/15 lg:col-span-3 sm:p-6" aria-labelledby="sev-heading">
                <div aria-hidden="true" className="pointer-events-none absolute -right-12 -top-16 h-56 w-56 rounded-full bg-cyan-400/10 blur-3xl" />
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <h2 id="sev-heading" className="text-base font-semibold text-white">Severity distribution</h2>
                    <p className="mt-1 text-sm text-indigo-100/70">Counts from saved GoMobSec findings</p>
                  </div>
                  {hasFindings && <Link href="/findings" className="text-sm font-semibold text-cyan-300 transition hover:text-white">Review findings <ArrowUpRight className="inline h-4 w-4" aria-hidden="true" /></Link>}
                </div>
                {hasFindings
                  ? <div className="relative mt-4"><SeverityChart counts={data.severity_counts} variant="dark" /></div>
                  : <p className="mt-6 text-sm text-indigo-100/70">No findings have been recorded yet.</p>}
              </section>
              <section className="relative isolate overflow-hidden rounded-3xl border border-emerald-200/20 bg-gradient-to-br from-teal-600 via-emerald-600 to-cyan-700 p-5 text-white shadow-xl shadow-emerald-950/15 lg:col-span-2 sm:p-6" aria-labelledby="cat-heading">
                <div aria-hidden="true" className="pointer-events-none absolute -right-10 -top-14 h-48 w-48 rounded-full bg-lime-200/20 blur-3xl" />
                <h2 id="cat-heading" className="relative text-base font-semibold text-white">Most common categories</h2>
                <p className="relative mt-1 text-sm text-emerald-50/80">Categories reported by the scanner</p>
                {data.top_categories.length === 0 ? (
                  <p className="mt-6 text-sm text-emerald-50/80">No categories recorded yet.</p>
                ) : (
                  <ul className="mt-4 space-y-4">
                    {data.top_categories.map((category, index) => {
                      const max = data.top_categories[0]?.count || 1;
                      const barTones = [
                        "from-lime-200 via-emerald-100 to-white",
                        "from-cyan-200 via-sky-100 to-white",
                        "from-violet-200 via-fuchsia-100 to-white",
                        "from-amber-200 via-orange-100 to-white",
                      ];
                      return (
                        <li key={category.category}>
                          <div className="relative mb-1 flex justify-between gap-3 text-sm">
                            <span className="truncate text-white/90">{category.category}</span>
                            <span className="font-semibold tabular-nums text-white">{category.count}</span>
                          </div>
                          <div className="h-2.5 overflow-hidden rounded-full bg-white/20 shadow-inner">
                            <div className={`h-full rounded-full bg-gradient-to-r ${barTones[index % barTones.length]} shadow-[0_0_16px_rgba(255,255,255,0.35)]`} style={{ width: `${Math.min(100, (category.count / max) * 100)}%` }} />
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </section>
            </div>

            <section className="overflow-hidden rounded-3xl border border-violet-200/50 bg-gradient-to-br from-violet-100 via-indigo-50 to-cyan-100 shadow-xl shadow-indigo-950/10" aria-labelledby="recent-heading">
              <div className="flex items-center justify-between border-b border-white/15 bg-gradient-to-r from-fuchsia-600 via-violet-600 to-indigo-700 px-5 py-4 text-white">
                <div>
                  <h2 id="recent-heading" className="text-base font-semibold text-white">Recent scans</h2>
                  <p className="mt-1 text-sm text-violet-100/80">Latest APKs assessed in this workspace</p>
                </div>
                <Link href="/scans" className="text-sm font-semibold text-white/90 transition hover:text-cyan-200">View all <ArrowUpRight className="inline h-4 w-4" aria-hidden="true" /></Link>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full min-w-[560px]">
                  <thead className="bg-indigo-100/70"><tr><th className="th text-indigo-900">APK</th><th className="th text-indigo-900">Package</th><th className="th text-indigo-900">Status</th><th className="th text-indigo-900">Created</th></tr></thead>
                  <tbody className="divide-y divide-indigo-100/80">
                    {data.recent_scans.map((scan) => (
                      <tr key={scan.id} className="bg-white/50 transition hover:bg-white/90">
                        <td className="td"><Link href={`/scans/${scan.id}`} className="font-semibold text-indigo-950 hover:text-fuchsia-700">{scan.original_filename}</Link></td>
                        <td className="td font-mono text-xs text-indigo-800">{scan.package_name ?? "—"}</td>
                        <td className="td"><StatusBadge status={scan.status} /></td>
                        <td className="td whitespace-nowrap text-indigo-800">{formatDate(scan.created_at)}</td>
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
