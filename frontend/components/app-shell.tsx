"use client";

import { BarChart3, ClipboardList, FilePlus2, FileText, Lightbulb, LogOut, Network, Settings, ShieldCheck, Smartphone } from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState, type ReactNode } from "react";
import { api, clearToken, getToken } from "@/lib/api";
import type { User } from "@/lib/types";

const NAV = [
  { href: "/dashboard", label: "Dashboard", icon: BarChart3 },
  { href: "/upload", label: "New Scan", icon: FilePlus2 },
  { href: "/scans", label: "Scans", icon: Smartphone },
  { href: "/findings", label: "Findings", icon: ClipboardList },
  { href: "/graph", label: "Security Graph", icon: Network },
  { href: "/remediations", label: "AI recommendations", icon: Lightbulb },
  { href: "/reports", label: "PDF reports", icon: FileText },
  { href: "/settings", label: "Settings", icon: Settings },
];

export function AppShell({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const graphPage = pathname === "/graph";
  const [user, setUser] = useState<User | null>(null);
  const [checked, setChecked] = useState(false);

  useEffect(() => {
    if (!getToken()) {
      router.replace("/login");
      return;
    }
    api<User>("/auth/me")
      .then((me) => setUser(me))
      .catch(() => {
        clearToken();
        router.replace("/login");
      })
      .finally(() => setChecked(true));
  }, [router]);

  function signOut() {
    clearToken();
    router.replace("/login");
  }

  if (!checked) {
    return <div className="flex min-h-screen items-center justify-center text-sm text-slate-500">Loading workspace…</div>;
  }

  return (
    <div className="flex min-h-screen">
      <aside className="hidden w-60 shrink-0 flex-col bg-emerald-800 text-emerald-50 md:flex">
        <div className="flex items-center gap-2 px-5 py-5">
          <ShieldCheck className="h-5 w-5 text-emerald-200" aria-hidden="true" />
          <span className="text-base font-semibold tracking-tight text-white">AndroidSec</span>
        </div>
        <nav className="flex flex-col gap-0.5 px-3" aria-label="Primary">
          {NAV.map((item) => {
            const active = pathname === item.href || pathname.startsWith(`${item.href}/`);
            return (
              <Link
                key={item.label}
                href={item.href}
                aria-current={active ? "page" : undefined}
                className={`flex items-center gap-3 rounded-md px-3 py-2 text-sm transition ${
                  active ? "bg-white/15 text-white" : "text-emerald-100 hover:bg-white/10 hover:text-white"}`}
              >
                <item.icon className="h-4 w-4" aria-hidden="true" />
                {item.label}
              </Link>
            );
          })}
        </nav>
        <p className="mt-auto px-5 py-4 text-xs leading-relaxed text-slate-400">
          Static APK analysis only. Assess APKs you are authorised to review.
        </p>
      </aside>
      <div className="flex min-w-0 flex-1 flex-col bg-slate-100">
        <header className="flex items-center justify-between border-b border-slate-200 bg-white px-6 py-3">
          <div className="flex items-center gap-2 text-sm text-slate-500">
            <span className="hidden sm:inline">Workspace</span>
            <span className="hidden sm:inline" aria-hidden="true">/</span>
            <span className="font-medium text-slate-800">{NAV.find((n) => pathname.startsWith(n.href))?.label ?? "AndroidSec"}</span>
          </div>
          <div className="flex items-center gap-4">
            <span className="hidden text-xs text-slate-500 sm:inline">{user?.email}</span>
            <button type="button" onClick={signOut} className="btn-secondary !py-1.5">
              <LogOut className="h-4 w-4" aria-hidden="true" />
              Sign out
            </button>
          </div>
        </header>
        <main className={graphPage
          ? "flex w-full flex-1 flex-col px-4 py-4 sm:px-5 sm:py-5"
          : "mx-auto w-full max-w-6xl flex-1 px-6 py-8"}>{children}</main>
      </div>
    </div>
  );
}
