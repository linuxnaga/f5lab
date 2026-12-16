import type { Metadata } from "next";

import { ToolkitShell } from "@/components/ToolkitShell";
import "./globals.css";

export const metadata: Metadata = {
  title: { default: "F5 LabForge AI", template: "%s | F5 Toolkit" },
  description: "Generate F5 BIG-IP troubleshooting labs, visualize APM access policies, and inspect Nginx configuration.",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" className="dark h-full antialiased">
      <body className="h-full overflow-hidden bg-slate-950">
        <ToolkitShell>{children}</ToolkitShell>
      </body>
    </html>
  );
}
