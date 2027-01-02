import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "MCP Attack Graph — Neurosymbolic Attack-Path & Blast-Radius Engine",
  description:
    "BloodHound for the Agentic AI & MCP Era. Deterministic multi-hop attack-path analysis, Lethal Trifecta detection, and interactive What-If remediation.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="antialiased selection:bg-rose-500/30 selection:text-rose-200">
        {children}
      </body>
    </html>
  );
}
