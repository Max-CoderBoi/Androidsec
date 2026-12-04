"use client";

import { CheckCircle2, CircleAlert, CircleDashed } from "lucide-react";
import { useEffect, useState } from "react";
import { Alert, PageHeader, Skeleton } from "@/components/ui";
import { api, API_BASE } from "@/lib/api";
import { errorText } from "@/lib/format";
import type { SystemStatus } from "@/lib/types";

function Row({ label, state, detail }: { label: string; state: "ok" | "warn" | "off"; detail: string }) {
  const Icon = state === "ok" ? CheckCircle2 : state === "warn" ? CircleAlert : CircleDashed;
  const color = state === "ok" ? "text-emerald-600" : state === "warn" ? "text-amber-600" : "text-slate-400";
  return (
    <li className="flex items-start gap-3 py-3">
      <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${color}`} aria-hidden="true" />
      <div>
        <p className="text-sm font-medium text-slate-900">{label}</p>
        <p className="text-sm text-slate-600">{detail}</p>
      </div>
    </li>
  );
}

export default function SettingsPage() {
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api<SystemStatus>("/system/status").then(setStatus).catch((err) => setError(errorText(err)));
  }, []);

  return (
    <>
      <PageHeader title="Settings" description="Connectivity and configuration status. Secrets are never displayed." />
      {error && <Alert tone="error">{error}</Alert>}
      {!error && !status && <Skeleton className="h-64" />}
      {status && (
        <div className="grid gap-6 lg:grid-cols-2">
          <section className="card p-5" aria-labelledby="conn-heading">
            <h2 id="conn-heading" className="text-sm font-semibold text-slate-900">Connections</h2>
            <ul className="mt-2 divide-y divide-slate-100">
              <Row label="MongoDB Atlas" state={status.database.reachable ? "ok" : "warn"}
                detail={!status.database.configured ? "MONGODB_URI is not set in .env." : status.database.reachable ? "Connected." : "Configured but not reachable."} />
              <Row label="GoMobSec" state={status.gomobsec.reachable ? "ok" : status.gomobsec.configured ? "warn" : "off"}
                detail={!status.gomobsec.enabled ? "GoMobSec integration is disabled in backend configuration."
                  : !status.gomobsec.configured ? "GOMOBSEC_API_KEY is not set. Expected service: " + status.gomobsec.base_url + "."
                  : status.gomobsec.reachable ? `Reachable at ${status.gomobsec.base_url}.`
                  : `Not reachable at ${status.gomobsec.base_url}. Check API access and the backend logs.`} />
              <Row label="Groq AI remediation" state={status.groq.configured ? "ok" : "off"}
                detail={status.groq.configured ? `Configured. Model: ${status.groq.model}.` : "Not configured. Add GROQ_API_KEY to the backend .env file and restart the API."} />
            </ul>
          </section>
          <section className="card p-5" aria-labelledby="cfg-heading">
            <h2 id="cfg-heading" className="text-sm font-semibold text-slate-900">Configuration</h2>
            <dl className="mt-3 space-y-3 text-sm">
              <div><dt className="text-xs uppercase text-slate-500">API base URL</dt><dd className="font-mono text-xs">{API_BASE}</dd></div>
              <div><dt className="text-xs uppercase text-slate-500">Maximum APK size</dt><dd>{status.storage.max_apk_mb} MB</dd></div>
              <div><dt className="text-xs uppercase text-slate-500">Maximum evidence attachment</dt><dd>{status.storage.max_evidence_mb} MB</dd></div>
              <div><dt className="text-xs uppercase text-slate-500">AI model (fixed)</dt><dd className="font-mono text-xs">{status.groq.model}</dd></div>
            </dl>
          </section>
        </div>
      )}
    </>
  );
}
