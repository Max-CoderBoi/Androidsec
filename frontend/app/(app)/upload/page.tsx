"use client";

import { ArrowRight, CheckCircle2, FileUp, ShieldAlert, ShieldCheck, X } from "lucide-react";
import { useRouter } from "next/navigation";
import { useRef, useState, type DragEvent } from "react";
import { Alert, PageHeader, Spinner } from "@/components/ui";
import { ApiError, uploadApk } from "@/lib/api";
import { formatBytes } from "@/lib/format";

const MAX_MB = Number(process.env.NEXT_PUBLIC_MAX_APK_MB ?? 100);

export default function UploadPage() {
  const router = useRouter();
  const inputRef = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [consent, setConsent] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [progress, setProgress] = useState<number | null>(null);
  const [error, setError] = useState<{ message: string; existingId?: string } | null>(null);

  function choose(candidate: File | undefined) {
    setError(null);
    if (!candidate) return;
    if (!candidate.name.toLowerCase().endsWith(".apk")) {
      setFile(null);
      setError({ message: "Only .apk files can be uploaded." });
      return;
    }
    if (candidate.size === 0) {
      setFile(null);
      setError({ message: "The selected APK is empty or cannot be read. Choose the APK again from a local folder." });
      return;
    }
    if (candidate.size > MAX_MB * 1024 * 1024) {
      setFile(null);
      setError({ message: `This file is larger than the ${MAX_MB} MB limit.` });
      return;
    }
    setFile(candidate);
  }

  function onDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    setDragging(false);
    choose(event.dataTransfer.files?.[0]);
  }

  async function submit() {
    if (!file || !consent) return;
    setError(null);
    setProgress(0);
    try {
      const scan = await uploadApk(file, "static", setProgress);
      router.push(`/scans/${scan.id}`);
    } catch (err) {
      setProgress(null);
      if (err instanceof ApiError) {
        const existing = err.code === "duplicate_apk" ? err.message.match(/scan ([a-f0-9]{24})/)?.[1] : undefined;
        setError({ message: err.message, existingId: existing });
      } else {
        setError({ message: "Upload failed. Try again." });
      }
    }
  }

  const uploading = progress !== null;

  return (
    <>
      <PageHeader title="New scan" description="Upload an Android APK for GoMobSec analysis." />
      <div className="grid gap-6 lg:grid-cols-3">
        <section className="space-y-5 rounded-3xl border border-indigo-100 bg-gradient-to-br from-white via-indigo-50/70 to-cyan-50/60 p-5 shadow-lg shadow-indigo-950/5 sm:p-6 lg:col-span-2" aria-labelledby="upload-heading">
          <h2 id="upload-heading" className="sr-only">Upload APK</h2>
          <div
            onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
            onDragLeave={() => setDragging(false)}
            onDrop={onDrop}
            className={`relative flex min-h-64 flex-col items-center justify-center overflow-hidden rounded-3xl border-2 border-dashed px-6 py-10 text-center transition sm:min-h-72 ${
              dragging ? "scale-[1.01] border-violet-500 bg-gradient-to-br from-violet-100 to-cyan-100 shadow-inner" : "border-indigo-200 bg-gradient-to-br from-violet-50 via-white to-cyan-50 hover:border-violet-400 hover:from-violet-50 hover:to-cyan-50"}`}
          >
            <span className="mb-4 grid h-16 w-16 place-items-center rounded-2xl bg-gradient-to-br from-violet-600 to-indigo-700 text-white shadow-lg shadow-indigo-200">
              <FileUp className="h-8 w-8" aria-hidden="true" />
            </span>
            <p className="text-base font-semibold text-slate-900">Drop your Android package here</p>
            <p className="mt-1 text-sm text-slate-500">Choose an APK from your device to begin a static scan.</p>
            <button type="button" className="mt-4 inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-violet-600 to-indigo-700 px-5 py-2.5 text-sm font-semibold text-white shadow-md shadow-indigo-200 transition hover:-translate-y-0.5 hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-60" onClick={() => inputRef.current?.click()} disabled={uploading}>
              <FileUp className="h-4 w-4" aria-hidden="true" /> Browse APK
            </button>
            <input
              ref={inputRef}
              type="file"
              accept=".apk,application/vnd.android.package-archive"
              className="sr-only"
              aria-label="APK file"
              onChange={(e) => { choose(e.target.files?.[0]); e.target.value = ""; }}
            />
            <p className="mt-4 rounded-full border border-slate-200 bg-white/80 px-3 py-1 text-xs font-medium text-slate-500">.apk only <span className="mx-1 text-slate-300">·</span> up to {MAX_MB} MB</p>
          </div>

          {file && (
            <div className="flex items-center justify-between gap-3 rounded-2xl border border-emerald-200 bg-gradient-to-r from-emerald-50 to-teal-50 px-4 py-3.5 text-sm shadow-sm">
              <div className="flex min-w-0 items-center gap-3">
                <span className="grid h-10 w-10 shrink-0 place-items-center rounded-xl bg-emerald-600 text-white shadow-sm">
                  <CheckCircle2 className="h-5 w-5" aria-hidden="true" />
                </span>
                <div className="min-w-0">
                  <p className="truncate font-semibold text-emerald-950">{file.name}</p>
                  <p className="mt-0.5 text-xs text-emerald-800">{formatBytes(file.size)} <span className="mx-1 text-emerald-400">·</span> Ready to scan</p>
                </div>
              </div>
              {!uploading && (
                <button type="button" className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-emerald-200 bg-white/80 px-3 py-2 text-xs font-semibold text-emerald-900 transition hover:border-rose-200 hover:bg-rose-50 hover:text-rose-800" onClick={() => setFile(null)}>
                  <X className="h-3.5 w-3.5" aria-hidden="true" /> Remove
                </button>
              )}
            </div>
          )}

          {uploading && (
            <div className="rounded-2xl border border-violet-200 bg-violet-50/80 p-4">
              <div className="mb-2 flex justify-between gap-3 text-xs font-medium text-violet-950">
                <span>{progress < 100 ? "Uploading APK securely…" : "Upload complete. Starting static analysis…"}</span>
                <span className="tabular-nums">{progress}%</span>
              </div>
              <div className="h-2.5 w-full overflow-hidden rounded-full bg-violet-200" role="progressbar" aria-valuenow={progress} aria-valuemin={0} aria-valuemax={100} aria-label="Upload progress">
                <div className="h-full rounded-full bg-gradient-to-r from-cyan-500 via-blue-600 to-violet-600 transition-all" style={{ width: `${progress}%` }} />
              </div>
            </div>
          )}

          {error && (
            <Alert tone="error">
              {error.message}
              {error.existingId && (
                <> <a className="ml-1 inline-flex items-center gap-1 rounded-lg bg-white px-2 py-1 font-semibold text-rose-800 underline decoration-rose-300 underline-offset-2" href={`/scans/${error.existingId}`}>Open the existing scan <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" /></a></>
              )}
            </Alert>
          )}

          <label className={`flex cursor-pointer items-start gap-3 rounded-2xl border p-4 text-sm transition ${
            consent ? "border-emerald-200 bg-gradient-to-r from-emerald-50 to-teal-50 text-emerald-950" : "border-amber-200 bg-gradient-to-r from-amber-50 to-orange-50 text-amber-950"}`}>
            <input type="checkbox" className="mt-0.5 h-4 w-4 shrink-0 rounded border-slate-300 accent-emerald-600" checked={consent}
              onChange={(e) => setConsent(e.target.checked)} />
            <span><span className="font-semibold">Authorisation required.</span> I confirm I am authorised to assess this application, or it is an intentionally vulnerable test app used in an isolated lab.</span>
          </label>

          <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
            <button type="button" className="inline-flex min-h-12 items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-indigo-700 via-violet-700 to-fuchsia-700 px-5 py-3 text-sm font-semibold text-white shadow-lg shadow-violet-200 transition hover:-translate-y-0.5 hover:brightness-110 disabled:cursor-not-allowed disabled:from-slate-400 disabled:via-slate-400 disabled:to-slate-500 disabled:shadow-none" disabled={!file || !consent || uploading} onClick={submit}>
              {uploading ? <Spinner label="Uploading…" /> : <>Upload and start static scan <ArrowRight className="h-4 w-4" aria-hidden="true" /></>}
            </button>
            <p className="text-xs text-slate-500">{!file ? "Select an APK to continue." : !consent ? "Confirm authorisation to enable scanning." : "Ready — this runs static analysis only."}</p>
          </div>
        </section>

        <aside className="overflow-hidden rounded-3xl border border-amber-200 bg-gradient-to-br from-amber-50 via-orange-50 to-rose-50 shadow-lg shadow-orange-950/5">
          <div className="border-b border-amber-200/80 bg-gradient-to-r from-amber-100/80 to-rose-100/70 p-5">
            <div className="flex items-center gap-3">
              <span className="grid h-10 w-10 place-items-center rounded-xl bg-gradient-to-br from-amber-500 to-orange-600 text-white shadow-md shadow-orange-200">
                <ShieldAlert className="h-5 w-5" aria-hidden="true" />
              </span>
              <div>
                <h2 className="font-semibold text-amber-950">Before you upload</h2>
                <p className="mt-0.5 text-xs text-amber-900/70">A few things to know</p>
              </div>
            </div>
          </div>
          <ul className="space-y-3 p-5 text-sm text-amber-950">
            <li className="flex gap-3 rounded-xl border border-white/80 bg-white/65 p-3">
              <span className="grid h-6 w-6 shrink-0 place-items-center rounded-lg bg-emerald-100 text-emerald-700"><ShieldCheck className="h-4 w-4" aria-hidden="true" /></span>
              <span>The APK is stored outside the web root and is never installed or executed on the server.</span>
            </li>
            <li className="flex gap-3 rounded-xl border border-white/80 bg-white/65 p-3">
              <span className="grid h-6 w-6 shrink-0 place-items-center rounded-lg bg-violet-100 text-violet-700"><ArrowRight className="h-4 w-4" aria-hidden="true" /></span>
              <span>AndroidSec sends the APK to GoMobSec for <strong>static analysis</strong>.</span>
            </li>
            <li className="flex gap-3 rounded-xl border border-white/80 bg-white/65 p-3">
              <span className="grid h-6 w-6 shrink-0 place-items-center rounded-lg bg-cyan-100 text-cyan-700"><CheckCircle2 className="h-4 w-4" aria-hidden="true" /></span>
              <span>Duplicate APKs (same SHA-256) are detected and not stored twice.</span>
            </li>
          </ul>
          <div className="mx-5 mb-5 rounded-xl border border-orange-200 bg-orange-100/80 p-3 text-xs leading-5 text-orange-950">
            <strong>Scope:</strong> this workflow does not install or run the app; dynamic testing is not performed.
          </div>
        </aside>
      </div>
    </>
  );
}
