import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "AndroidSec — Android Vulnerability Assessment",
  description: "Static Android APK security analysis and advisory remediation.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="font-sans">{children}</body>
    </html>
  );
}
