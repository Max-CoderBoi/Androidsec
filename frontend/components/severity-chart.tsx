"use client";

import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";
import { SEVERITY_FILL } from "@/lib/format";
import { SEVERITIES, type Severity } from "@/lib/types";

/** Renders only stored counts. The caller decides whether to show it (no invented data). */
export function SeverityChart({ counts, variant = "light" }: {
  counts: Partial<Record<Severity, number>>;
  variant?: "light" | "dark";
}) {
  const data = SEVERITIES.map((severity) => ({ severity, count: counts[severity] ?? 0 }));
  const total = data.reduce((sum, item) => sum + item.count, 0);
  const centerText = variant === "dark" ? "text-white" : "text-slate-900";
  const mutedText = variant === "dark" ? "text-indigo-100/70" : "text-slate-500";
  const labelText = variant === "dark" ? "text-indigo-100" : "text-slate-600";
  return (
    <div className="grid items-center gap-6 sm:grid-cols-2" role="img"
      aria-label={`Findings by severity: ${data.map((d) => `${d.severity} ${d.count}`).join(", ")}`}>
      <div className="relative mx-auto h-56 w-full max-w-[260px]">
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie data={data} dataKey="count" nameKey="severity" innerRadius="64%" outerRadius="88%"
              paddingAngle={total ? 2 : 0} stroke="#fff" strokeWidth={2} isAnimationActive={false}>
              {data.map((entry) => <Cell key={entry.severity} fill={SEVERITY_FILL[entry.severity]} />)}
            </Pie>
            <Tooltip formatter={(value, name) => [value, name]} />
          </PieChart>
        </ResponsiveContainer>
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
          <span className={`text-3xl font-semibold tabular-nums ${centerText}`}>{total}</span>
          <span className={`text-xs ${mutedText}`}>findings</span>
        </div>
      </div>
      <ul className="space-y-3">
        {data.map((item) => (
          <li key={item.severity} className="flex items-center justify-between gap-4 text-sm">
            <span className={`flex items-center gap-2 ${labelText}`}>
              <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: SEVERITY_FILL[item.severity] }} />
              {item.severity}
            </span>
            <span className={`font-semibold tabular-nums ${centerText}`}>{item.count}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
