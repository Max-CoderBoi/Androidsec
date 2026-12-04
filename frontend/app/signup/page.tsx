"use client";

import { ShieldCheck } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { Alert } from "@/components/ui";
import { api, ApiError, setToken } from "@/lib/api";

export default function SignupPage() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [errors, setErrors] = useState<{ email?: string; password?: string; confirmPassword?: string }>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  function validate(): boolean {
    const next: typeof errors = {};
    if (!/^\S+@\S+\.\S+$/.test(email.trim())) next.email = "Enter a valid email address.";
    if (password.length < 8) next.password = "Use at least 8 characters.";
    if (confirmPassword !== password) next.confirmPassword = "Passwords do not match.";
    setErrors(next);
    return Object.keys(next).length === 0;
  }

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError(null);
    if (!validate()) return;
    setBusy(true);
    try {
      const result = await api<{ access_token: string }>("/auth/signup", {
        method: "POST",
        json: { email: email.trim(), password },
      });
      setToken(result.access_token);
      router.replace("/dashboard");
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        setFormError("An account with this email already exists. Sign in instead.");
      } else {
        setFormError(err instanceof Error ? err.message : "Account creation failed. Try again.");
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="flex min-h-screen items-center justify-center px-4 py-10">
      <div className="w-full max-w-sm">
        <div className="mb-6 flex items-center gap-2 text-slate-900">
          <ShieldCheck className="h-6 w-6 text-primary" aria-hidden="true" />
          <span className="text-lg font-semibold tracking-tight">AndroidSec</span>
        </div>
        <form onSubmit={onSubmit} noValidate className="card space-y-4 p-6" aria-labelledby="signup-heading">
          <div>
            <h1 id="signup-heading" className="text-base font-semibold">Create your account</h1>
            <p className="mt-1 text-sm text-slate-600">Sign up to start using AndroidSec.</p>
          </div>
          {formError && <Alert tone="error">{formError}</Alert>}
          <div>
            <label htmlFor="email" className="mb-1 block text-sm font-medium text-slate-700">Email</label>
            <input id="email" name="email" type="email" autoComplete="email" required className="field"
              value={email} onChange={(event) => setEmail(event.target.value)} aria-invalid={!!errors.email}
              aria-describedby={errors.email ? "email-error" : undefined} />
            {errors.email && <p id="email-error" className="mt-1 text-xs text-red-700">{errors.email}</p>}
          </div>
          <div>
            <label htmlFor="password" className="mb-1 block text-sm font-medium text-slate-700">Password</label>
            <input id="password" name="password" type="password" autoComplete="new-password" required className="field"
              value={password} onChange={(event) => setPassword(event.target.value)} aria-invalid={!!errors.password}
              aria-describedby={errors.password ? "password-error" : "password-hint"} />
            {errors.password
              ? <p id="password-error" className="mt-1 text-xs text-red-700">{errors.password}</p>
              : <p id="password-hint" className="mt-1 text-xs text-slate-500">At least 8 characters.</p>}
          </div>
          <div>
            <label htmlFor="confirm-password" className="mb-1 block text-sm font-medium text-slate-700">Confirm password</label>
            <input id="confirm-password" name="confirm-password" type="password" autoComplete="new-password" required className="field"
              value={confirmPassword} onChange={(event) => setConfirmPassword(event.target.value)}
              aria-invalid={!!errors.confirmPassword}
              aria-describedby={errors.confirmPassword ? "confirm-password-error" : undefined} />
            {errors.confirmPassword && <p id="confirm-password-error" className="mt-1 text-xs text-red-700">{errors.confirmPassword}</p>}
          </div>
          <button type="submit" className="btn-primary w-full" disabled={busy}>
            {busy ? "Creating account…" : "Create account"}
          </button>
          <p className="text-center text-sm text-slate-600">
            Already set up? <Link href="/login" className="font-medium text-primary hover:underline">Sign in</Link>
          </p>
        </form>
      </div>
    </main>
  );
}
