"use client";

import { FileUp, ShieldAlert } from "lucide-react";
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
        <section className="card space-y-5 p-6 lg:col-span-2" aria-labelledby="upload-heading">
          <h2 id="upload-heading" className="sr-only">Upload APK</h2>
          <div
            onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
            onDragLeave={() => setDragging(false)}
            onDrop={onDrop}
            className={`flex flex-col items-center justify-center rounded-lg border-2 border-dashed px-6 py-10 text-center transition ${
              dragging ? "border-primary bg-sky-50" : "border-slate-300 bg-slate-50"}`}
          >
            <FileUp className="mb-3 h-7 w-7 text-slate-400" aria-hidden="true" />
            <p className="text-sm font-medium text-slate-800">Drag and drop an APK here</p>
            <p className="mt-1 text-xs text-slate-500">or</p>
            <button type="button" className="btn-secondary mt-2" onClick={() => inputRef.current?.click()} disabled={uploading}>
              Browse files
            </button>
            <input
              ref={inputRef}
              type="file"
              accept=".apk,application/vnd.android.package-archive"
              className="sr-only"
              aria-label="APK file"
              onChange={(e) => choose(e.target.files?.[0])}
            />
            <p className="mt-3 text-xs text-slate-500">.apk only · up to {MAX_MB} MB</p>
          </div>

          {file && (
            <div className="flex items-center justify-between rounded-md border border-slate-200 px-4 py-3 text-sm">
              <div>
                <p className="font-medium text-slate-900">{file.name}</p>
                <p className="text-xs text-slate-500">{formatBytes(file.size)}</p>
              </div>
              {!uploading && (
                <button type="button" className="text-sm text-slate-600 hover:text-slate-900" onClick={() => setFile(null)}>
                  Remove
                </button>
              )}
            </div>
          )}

          <div className="rounded-md border border-emerald-200 bg-emerald-50 p-3 text-sm text-emerald-900">
            <p className="font-medium">Static APK analysis</p>
            <p className="mt-1 text-xs">
              AndroidSec sends the APK to GoMobSec for static inspection. It does not install or run the app, or perform runtime/device testing.
            </p>
          </div>

          {uploading && (
            <div>
              <div className="mb-1 flex justify-between text-xs text-slate-600">
                <span>{progress < 100 ? "Uploading" : "Stored. Starting GoMobSec analysis…"}</span>
                <span className="tabular-nums">{progress}%</span>
              </div>
              <div className="h-2 w-full overflow-hidden rounded-full bg-slate-200" role="progressbar" aria-valuenow={progress} aria-valuemin={0} aria-valuemax={100} aria-label="Upload progress">
                <div className="h-full bg-primary transition-all" style={{ width: `${progress}%` }} />
              </div>
            </div>
          )}

          {error && (
            <Alert tone="error">
              {error.message}
              {error.existingId && (
                <> <a className="font-medium underline" href={`/scans/${error.existingId}`}>Open the existing scan</a>.</>
              )}
            </Alert>
          )}

          <label className="flex items-start gap-3 text-sm text-slate-700">
            <input type="checkbox" className="mt-1 h-4 w-4 rounded border-slate-300" checked={consent}
              onChange={(e) => setConsent(e.target.checked)} />
            <span>I confirm I am authorised to assess this application, or it is an intentionally vulnerable test app used in an isolated lab.</span>
          </label>

          <div className="flex items-center gap-3">
            <button type="button" className="btn-primary" disabled={!file || !consent || uploading} onClick={submit}>
              {uploading ? <Spinner label="Uploading…" /> : "Upload and start scan"}
            </button>
          </div>
        </section>

        <aside className="card space-y-3 p-5 text-sm text-slate-600">
          <div className="flex items-center gap-2 text-slate-900">
            <ShieldAlert className="h-4 w-4 text-amber-600" aria-hidden="true" />
            <h2 className="font-semibold">Before you upload</h2>
          </div>
          <ul className="list-disc space-y-2 pl-5">
            <li>The APK is stored outside the web root and is never installed or executed on the server.</li>
            <li>The selected analysis mode and APK are sent to GoMobSec by the AndroidSec backend.</li>
            <li>Duplicate APKs (same SHA-256) are detected and not stored twice.</li>
          </ul>
        </aside>
      </div>
    </>
  );
}
