"use client";

import { ShieldCheck } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { Alert } from "@/components/ui";
import { api, ApiError, setToken } from "@/lib/api";

export default function LoginPage() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [errors, setErrors] = useState<{ email?: string; password?: string }>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  function validate(): boolean {
    const next: typeof errors = {};
    if (!/^\S+@\S+\.\S+$/.test(email.trim())) next.email = "Enter a valid email address.";
    if (password.length < 1) next.password = "Enter your password.";
    setErrors(next);
    return Object.keys(next).length === 0;
  }

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError(null);
    if (!validate()) return;
    setBusy(true);
    try {
      const result = await api<{ access_token: string }>("/auth/login", {
        method: "POST",
        json: { email: email.trim(), password },
      });
      setToken(result.access_token);
      router.replace("/dashboard");
    } catch (err) {
      if (err instanceof ApiError && err.status === 429) {
        setFormError(`Too many attempts. Wait ${err.retryAfter ?? 60} seconds and try again.`);
      } else if (err instanceof ApiError && err.status === 401) {
        setFormError("Email or password is incorrect.");
      } else {
        setFormError(err instanceof Error ? err.message : "Sign-in failed. Try again.");
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center px-4">
      <div className="w-full max-w-sm">
        <div className="mb-6 flex items-center gap-2 text-slate-900">
          <ShieldCheck className="h-6 w-6 text-primary" aria-hidden="true" />
          <span className="text-lg font-semibold tracking-tight">AndroidSec</span>
        </div>
        <form onSubmit={onSubmit} noValidate className="card space-y-4 p-6" aria-labelledby="login-heading">
          <h1 id="login-heading" className="text-base font-semibold">Sign in to AndroidSec</h1>
          {formError && <Alert tone="error">{formError}</Alert>}
          <div>
            <label htmlFor="email" className="mb-1 block text-sm font-medium text-slate-700">Email</label>
            <input id="email" name="email" type="email" autoComplete="username" className="field"
              value={email} onChange={(e) => setEmail(e.target.value)} aria-invalid={!!errors.email}
              aria-describedby={errors.email ? "email-error" : undefined} />
            {errors.email && <p id="email-error" className="mt-1 text-xs text-red-700">{errors.email}</p>}
          </div>
          <div>
            <label htmlFor="password" className="mb-1 block text-sm font-medium text-slate-700">Password</label>
            <input id="password" name="password" type="password" autoComplete="current-password" className="field"
              value={password} onChange={(e) => setPassword(e.target.value)} aria-invalid={!!errors.password}
              aria-describedby={errors.password ? "password-error" : undefined} />
            {errors.password && <p id="password-error" className="mt-1 text-xs text-red-700">{errors.password}</p>}
          </div>
          <button type="submit" className="btn-primary w-full" disabled={busy}>
            {busy ? "Signing in…" : "Sign in"}
          </button>
          <p className="text-center text-sm text-slate-600">
            New to AndroidSec? <Link href="/signup" className="font-medium text-primary hover:underline">Create an account</Link>
          </p>
        </form>
      </div>
    </div>
  );
}
