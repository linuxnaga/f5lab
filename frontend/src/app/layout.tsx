import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "F5 LabForge AI",
  description: "Generate realistic F5 BIG-IP troubleshooting labs and deploy them to Containerlab, EVE-NG, Proxmox VE or AWS.",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" className="dark h-full antialiased">
      <body className="min-h-full bg-slate-950">{children}</body>
    </html>
  );
}
