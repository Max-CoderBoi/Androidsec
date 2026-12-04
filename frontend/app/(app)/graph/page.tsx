"use client";

import Link from "next/link";
import { ArrowLeft, ArrowRight, ArrowUpRight, Network, Package, Search, X } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { Alert, EmptyState, PageHeader, SeverityBadge, Skeleton } from "@/components/ui";
import { apiRequest, query } from "@/lib/api";
import { errorText, formatDate } from "@/lib/format";
import { SEVERITIES, type Finding, type Scan, type Severity } from "@/lib/types";

const PAGE_SIZE = 8;
const MIN_GRAPH_WIDTH = 780;
const ROW_GAP = 84;
const ROOT_X = 20;
const FIRST_ROW_CENTER = 72;

const severityTones: Record<Severity, string> = {
  Critical: "from-rose-600 to-red-800 ring-rose-200/40",
  High: "from-orange-500 to-rose-700 ring-orange-200/40",
  Medium: "from-amber-500 to-orange-700 ring-amber-100/40",
  Low: "from-sky-600 to-cyan-800 ring-sky-200/40",
  Informational: "from-slate-600 to-indigo-800 ring-slate-200/30",
};

function findingLocation(finding: Finding): string {
  return finding.component ?? finding.file_path ?? finding.endpoint ?? finding.provider_analysis?.location ?? "Location not reported";
}

export default function SecurityGraphPage() {
  const graphViewportRef = useRef<HTMLDivElement>(null);
  const [scans, setScans] = useState<Scan[] | null>(null);
  const [findings, setFindings] = useState<Finding[] | null>(null);
  const [availableGraphWidth, setAvailableGraphWidth] = useState(MIN_GRAPH_WIDTH);
  const [availableGraphHeight, setAvailableGraphHeight] = useState(500);
  const [scanId, setScanId] = useState("");
  const [findingId, setFindingId] = useState("");
  const [severity, setSeverity] = useState<"" | Severity>("");
  const [category, setCategory] = useState("");
  const [page, setPage] = useState(1);
  const [error, setError] = useState<string | null>(null);
  const [detailsOpen, setDetailsOpen] = useState(false);

  useEffect(() => {
    let active = true;
    apiRequest<Scan[]>(`/scans${query({ page: 1, page_size: 100 })}`)
      .then(({ data }) => {
        if (!active) return;
        setScans(data);
        setScanId((current) => current && data.some((scan) => scan.id === current)
          ? current
          : data.find((scan) => scan.status === "completed")?.id ?? data[0]?.id ?? "");
        setError(null);
      })
      .catch((err) => {
        if (active) setError(errorText(err));
      });
    return () => { active = false; };
  }, []);

  useEffect(() => {
    if (!scanId) {
      setFindings([]);
      return;
    }
    let active = true;
    setFindings(null);
    setError(null);
    apiRequest<Finding[]>(`/findings${query({ scan_id: scanId, page: 1, page_size: 200 })}`)
      .then(({ data }) => {
        if (!active) return;
        setFindings(data);
        setPage(1);
        setFindingId(data[0]?.id ?? "");
      })
      .catch((err) => {
        if (active) setError(errorText(err));
      });
    return () => { active = false; };
  }, [scanId]);

  useEffect(() => {
    const viewport = graphViewportRef.current;
    if (!viewport) return;
    const updateWidth = () => {
      const bounds = viewport.getBoundingClientRect();
      const width = Math.floor(bounds.width);
      const height = Math.floor(window.innerHeight - bounds.top - 16);
      setAvailableGraphWidth((current) => current === width ? current : width);
      setAvailableGraphHeight((current) => current === height ? current : height);
    };
    updateWidth();
    const observer = new ResizeObserver(updateWidth);
    observer.observe(viewport);
    window.addEventListener("resize", updateWidth);
    return () => {
      observer.disconnect();
      window.removeEventListener("resize", updateWidth);
    };
  }, [findings, scanId, severity, category]);

  useEffect(() => {
    if (!detailsOpen) return;
    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key === "Escape") setDetailsOpen(false);
    };
    window.addEventListener("keydown", closeOnEscape);
    return () => window.removeEventListener("keydown", closeOnEscape);
  }, [detailsOpen]);

  const selectedScan = scans?.find((scan) => scan.id === scanId) ?? null;
  const filteredFindings = useMemo(
    () => (findings ?? []).filter((finding) =>
      (!severity || finding.severity === severity) && (!category || finding.category === category)),
    [findings, severity, category],
  );
  const categoryCounts = useMemo(() => {
    const counts = new Map<string, number>();
    filteredFindings.forEach((finding) => {
      const name = finding.category || "Uncategorized";
      counts.set(name, (counts.get(name) ?? 0) + 1);
    });
    return counts;
  }, [filteredFindings]);
  const pageCount = Math.max(1, Math.ceil(filteredFindings.length / PAGE_SIZE));
  const pageFindings = filteredFindings.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);
  const selectedFinding = pageFindings.find((finding) => finding.id === findingId) ?? pageFindings[0] ?? null;
  const graphWidth = Math.max(MIN_GRAPH_WIDTH, availableGraphWidth);
  const rootWidth = Math.min(230, Math.max(160, Math.round(graphWidth * 0.2)));
  const categoryWidth = Math.min(230, Math.max(150, Math.round(graphWidth * 0.2)));
  const findingWidth = Math.min(360, Math.max(210, Math.round(graphWidth * 0.31)));
  const categoryX = Math.round(graphWidth * 0.35);
  const findingX = graphWidth - findingWidth - 20;
  const minimumGraphHeight = Math.max(340, FIRST_ROW_CENTER * 2 + Math.max(0, pageFindings.length - 1) * ROW_GAP + 72);
  const graphHeight = Math.max(minimumGraphHeight, availableGraphHeight);
  const rowGap = pageFindings.length > 1
    ? (graphHeight - FIRST_ROW_CENTER * 2 - 72) / (pageFindings.length - 1)
    : ROW_GAP;
  const rowCenters = pageFindings.map((_, index) => pageFindings.length === 1
    ? graphHeight / 2
    : FIRST_ROW_CENTER + index * rowGap);
  const rootCenter = graphHeight / 2;
  const rootControlX = ROOT_X + rootWidth + (categoryX - ROOT_X - rootWidth) / 2;
  const findingControlX = categoryX + categoryWidth + (findingX - categoryX - categoryWidth) / 2;
  const graphCategories = [...new Set(pageFindings.map((finding) => finding.category || "Uncategorized"))].map((name) => {
    const indexes = pageFindings
      .map((finding, index) => ({ finding, index }))
      .filter(({ finding }) => (finding.category || "Uncategorized") === name)
      .map(({ index }) => index);
    const center = indexes.reduce((sum, index) => sum + rowCenters[index], 0) / indexes.length;
    return { name, center, count: categoryCounts.get(name) ?? indexes.length };
  });

  useEffect(() => {
    setPage((current) => Math.min(current, pageCount));
  }, [pageCount]);

  if (scans === null && !error) {
    return <div className="space-y-4"><Skeleton className="h-10 w-64" /><Skeleton className="h-96" /></div>;
  }

  return (
    <>
      <PageHeader
        title="Security Graph"
        description="Explore how findings from a static APK scan are grouped by category."
        actions={<Link href="/findings" className="btn-secondary"><Search className="h-4 w-4" aria-hidden="true" /> Browse findings</Link>}
      />

      {error && <Alert tone="error">{error}</Alert>}
      {!error && scans?.length === 0 && (
        <EmptyState
          title="No APK scans yet"
          body="Upload an APK to build a graph from its static findings."
          action={<Link href="/upload" className="btn-primary">Upload APK</Link>}
        />
      )}

      {scans && scans.length > 0 && (
        <div className="space-y-5">
          <section className="flex flex-wrap items-end gap-3 rounded-2xl border border-indigo-100 bg-gradient-to-r from-indigo-50 via-violet-50 to-cyan-50 p-4 shadow-sm">
            <div className="min-w-[240px] flex-1">
              <label htmlFor="graph-scan" className="mb-1 block text-xs font-semibold uppercase tracking-wide text-indigo-800">APK scan</label>
              <select id="graph-scan" className="field border-indigo-200 bg-white/80" value={scanId} onChange={(event) => {
                setScanId(event.target.value);
                setCategory("");
                setSeverity("");
                setPage(1);
                setDetailsOpen(false);
              }}>
                {scans.map((scan) => (
                  <option key={scan.id} value={scan.id}>{scan.original_filename} · {scan.status}</option>
                ))}
              </select>
            </div>
            <div className="w-full sm:w-52">
              <label htmlFor="graph-severity" className="mb-1 block text-xs font-semibold uppercase tracking-wide text-indigo-800">Severity</label>
              <select id="graph-severity" className="field border-indigo-200 bg-white/80" value={severity} onChange={(event) => {
                setSeverity(event.target.value as "" | Severity);
                setPage(1);
                setDetailsOpen(false);
              }}>
                <option value="">All severities</option>
                {SEVERITIES.map((item) => <option key={item} value={item}>{item}</option>)}
              </select>
            </div>
            <div className="rounded-xl border border-white/80 bg-white/65 px-4 py-2.5 text-sm text-indigo-950 shadow-sm">
              <span className="font-semibold tabular-nums">{filteredFindings.length}</span> findings
              <span className="mx-2 text-indigo-300">·</span>
              <span className="font-semibold tabular-nums">{selectedScan?.package_name || "Package not reported"}</span>
            </div>
          </section>

          {!findings && !error ? (
            <Skeleton className="h-[520px]" />
          ) : findings && findings.length === 0 ? (
            <EmptyState
              title="No findings for this scan"
              body="The selected APK has no saved static findings to graph."
              action={<Link href={selectedScan ? `/scans/${selectedScan.id}` : "/scans"} className="btn-secondary">Open scan</Link>}
            />
          ) : filteredFindings.length === 0 ? (
            <EmptyState title="No findings match these filters" body="Choose another severity or clear the selected category." />
          ) : (
            <>
              <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
                <p className="text-sm text-slate-600">
                  Connections show APK-to-category grouping, not attack paths.
                  {category && <button type="button" className="ml-2 font-semibold text-primary hover:underline" onClick={() => { setCategory(""); setPage(1); setDetailsOpen(false); }}>Clear category filter</button>}
                </p>
                <div className="flex items-center gap-2">
                  <span className="text-xs font-medium text-slate-500">Page {page} of {pageCount}</span>
                  {selectedFinding && (
                    <button type="button" className="btn-secondary !px-3 !py-2" onClick={() => setDetailsOpen(true)}>
                      <Network className="h-4 w-4" aria-hidden="true" /> Finding details
                    </button>
                  )}
                  <button type="button" className="btn-secondary !px-2.5 !py-2" onClick={() => { setPage((current) => Math.max(1, current - 1)); setDetailsOpen(false); }} disabled={page <= 1} aria-label="Previous graph page">
                    <ArrowLeft className="h-4 w-4" aria-hidden="true" />
                  </button>
                  <button type="button" className="btn-secondary !px-2.5 !py-2" onClick={() => { setPage((current) => Math.min(pageCount, current + 1)); setDetailsOpen(false); }} disabled={page >= pageCount} aria-label="Next graph page">
                    <ArrowRight className="h-4 w-4" aria-hidden="true" />
                  </button>
                </div>
              </div>

              <div className="space-y-5">
                <section className="w-full overflow-hidden rounded-3xl border border-indigo-300/20 bg-slate-950 p-3 shadow-xl shadow-indigo-950/15 sm:p-4" aria-label="APK findings graph">
                  <div ref={graphViewportRef} className="w-full overflow-x-auto rounded-2xl">
                    <div className="relative mx-auto rounded-2xl bg-slate-950" style={{
                      width: graphWidth,
                      height: graphHeight,
                      backgroundImage: "radial-gradient(rgba(148,163,184,0.2) 1px, transparent 1px)",
                      backgroundSize: "24px 24px",
                    }}>
                    <svg className="pointer-events-none absolute inset-0" width={graphWidth} height={graphHeight} viewBox={`0 0 ${graphWidth} ${graphHeight}`} aria-hidden="true">
                      <defs>
                        <linearGradient id="graph-edge" x1="0" x2="1">
                          <stop offset="0%" stopColor="#22d3ee" stopOpacity="0.35" />
                          <stop offset="100%" stopColor="#c084fc" stopOpacity="0.75" />
                        </linearGradient>
                      </defs>
                      {graphCategories.map((group) => (
                        <path
                          key={`root-${group.name}`}
                          d={`M ${ROOT_X + rootWidth} ${rootCenter} C ${rootControlX} ${rootCenter}, ${rootControlX} ${group.center}, ${categoryX} ${group.center}`}
                          fill="none"
                          stroke="url(#graph-edge)"
                          strokeWidth="2"
                        />
                      ))}
                      {pageFindings.map((finding, index) => {
                        const name = finding.category || "Uncategorized";
                        const group = graphCategories.find((item) => item.name === name);
                        const center = rowCenters[index];
                        return group ? (
                          <path
                            key={`finding-${finding.id}`}
                            d={`M ${categoryX + categoryWidth} ${group.center} C ${findingControlX} ${group.center}, ${findingControlX} ${center}, ${findingX} ${center}`}
                            fill="none"
                            stroke={finding.id === selectedFinding?.id ? "#f0abfc" : "#67e8f9"}
                            strokeOpacity={finding.id === selectedFinding?.id ? 0.95 : 0.45}
                            strokeWidth={finding.id === selectedFinding?.id ? 3 : 1.5}
                          />
                        ) : null;
                      })}
                    </svg>

                    <div className="absolute z-10" style={{ left: ROOT_X, top: rootCenter - 42, width: rootWidth }}>
                      <div className="rounded-2xl border border-cyan-200/25 bg-gradient-to-br from-slate-900 via-indigo-950 to-blue-950 p-4 text-white shadow-lg shadow-cyan-950/30">
                        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.16em] text-cyan-200">
                          <Package className="h-3.5 w-3.5" aria-hidden="true" /> APK
                        </div>
                        <p className="mt-2 line-clamp-2 text-sm font-semibold leading-5">{selectedScan?.original_filename}</p>
                      </div>
                    </div>

                    {graphCategories.map((group) => (
                      <button
                        type="button"
                        key={group.name}
                        aria-pressed={category === group.name}
                        onClick={() => { setCategory(category === group.name ? "" : group.name); setPage(1); setDetailsOpen(false); }}
                        className={`absolute z-10 rounded-2xl border px-4 py-3.5 text-left text-white shadow-lg transition hover:-translate-y-0.5 hover:brightness-110 ${
                          category === group.name ? "border-cyan-200 bg-gradient-to-br from-fuchsia-500 via-violet-600 to-indigo-700 ring-2 ring-cyan-200/70" : "border-violet-200/25 bg-gradient-to-br from-violet-600 via-indigo-700 to-blue-900"
                        }`}
                        style={{ left: categoryX, top: group.center - 34, width: categoryWidth }}
                      >
                        <span className="block truncate text-sm font-semibold">{group.name}</span>
                        <span className="mt-1 block text-xs text-violet-100/80">{group.count} findings · filter</span>
                      </button>
                    ))}

                    {pageFindings.map((finding, index) => (
                      <button
                        type="button"
                        key={finding.id}
                        aria-pressed={finding.id === selectedFinding?.id}
                        onClick={() => { setFindingId(finding.id); setDetailsOpen(true); }}
                        className={`absolute z-10 rounded-2xl border bg-gradient-to-br px-4 py-3 text-left text-white shadow-lg transition hover:-translate-y-0.5 hover:brightness-110 ${severityTones[finding.severity]} ${
                          finding.id === selectedFinding?.id ? "ring-2 ring-cyan-100 shadow-cyan-400/30" : ""
                        }`}
                        style={{ left: findingX, top: rowCenters[index] - 34, width: findingWidth }}
                      >
                        <span className="block truncate text-sm font-semibold">{finding.title}</span>
                        <span className="mt-1 block truncate text-xs text-white/80">{finding.severity} · {findingLocation(finding)}</span>
                      </button>
                    ))}
                  </div>
                  </div>
                </section>
              </div>

              {detailsOpen && selectedFinding && (
                <div
                  className="fixed inset-0 z-[60] flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-sm"
                  onMouseDown={(event) => {
                    if (event.target === event.currentTarget) setDetailsOpen(false);
                  }}
                >
                  <section role="dialog" aria-modal="true" aria-labelledby="selected-finding-title" className="max-h-[90vh] w-full max-w-3xl overflow-y-auto rounded-3xl border border-indigo-200 bg-gradient-to-br from-white via-cyan-50 to-violet-100 shadow-2xl shadow-slate-950/40">
                    <div className="bg-gradient-to-r from-indigo-700 via-violet-700 to-fuchsia-700 p-5 text-white sm:p-6">
                      <div className="flex items-start justify-between gap-4">
                        <div>
                          <span className="inline-flex items-center gap-2 rounded-full border border-white/20 bg-white/10 px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wide text-violet-100">
                            <Network className="h-3.5 w-3.5" aria-hidden="true" /> Finding details
                          </span>
                          <div className="mt-3 flex flex-wrap items-center gap-3">
                            <SeverityBadge severity={selectedFinding.severity} />
                            <h2 id="selected-finding-title" className="text-lg font-semibold leading-snug sm:text-xl">{selectedFinding.title}</h2>
                          </div>
                          <p className="mt-1 text-sm text-violet-100/80">{selectedFinding.category}</p>
                        </div>
                        <button type="button" aria-label="Close finding details" onClick={() => setDetailsOpen(false)} className="grid h-9 w-9 shrink-0 place-items-center rounded-xl border border-white/20 bg-white/10 text-white transition hover:bg-white/20">
                          <X className="h-4 w-4" aria-hidden="true" />
                        </button>
                      </div>
                    </div>
                    <div className="grid gap-5 p-5 md:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)] sm:p-6">
                      <div className="space-y-4">
                        <div>
                          <h3 className="text-xs font-semibold uppercase tracking-wide text-indigo-800">Description</h3>
                          <p className="mt-1 text-sm leading-6 text-slate-700">{selectedFinding.description || "No description was supplied by the scanner."}</p>
                        </div>
                        {selectedFinding.recommendation && (
                          <div className="rounded-xl border border-emerald-200 bg-emerald-50 p-3">
                            <h3 className="text-xs font-semibold uppercase tracking-wide text-emerald-900">Scanner recommendation</h3>
                            <p className="mt-1 text-sm leading-5 text-emerald-950">{selectedFinding.recommendation}</p>
                          </div>
                        )}
                      </div>
                      <div className="space-y-4">
                        <dl className="grid grid-cols-2 gap-3">
                          <div className="rounded-xl bg-white/75 p-3">
                            <dt className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">Location</dt>
                            <dd className="mt-1 break-all font-mono text-xs text-indigo-950">{findingLocation(selectedFinding)}</dd>
                          </div>
                          <div className="rounded-xl bg-white/75 p-3">
                            <dt className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">CWE</dt>
                            <dd className="mt-1 text-xs font-semibold text-indigo-950">{selectedFinding.cwe || "Not reported"}</dd>
                          </div>
                          <div className="rounded-xl bg-white/75 p-3">
                            <dt className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">Review status</dt>
                            <dd className="mt-1 text-xs font-semibold capitalize text-indigo-950">{selectedFinding.verification_status.replace("_", " ")}</dd>
                          </div>
                          <div className="rounded-xl bg-white/75 p-3">
                            <dt className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">Scan date</dt>
                            <dd className="mt-1 text-xs font-semibold text-indigo-950">{selectedScan ? formatDate(selectedScan.created_at) : "—"}</dd>
                          </div>
                        </dl>
                        <Link href={`/findings/${selectedFinding.id}`} className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-indigo-600 to-violet-600 px-4 py-2.5 text-sm font-semibold text-white shadow-md transition hover:brightness-110">
                          Open finding details <ArrowUpRight className="h-4 w-4" aria-hidden="true" />
                        </Link>
                      </div>
                    </div>
                  </section>
                </div>
              )}
            </>
          )}
        </div>
      )}
    </>
  );
}
