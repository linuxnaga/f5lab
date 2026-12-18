import type { Metadata } from "next";

import { ToolkitShell } from "@/components/ToolkitShell";
import "./globals.css";

export const metadata: Metadata = {
  title: { default: "F5 Toolkit", template: "%s | F5 Toolkit" },
  description: "Read, check and troubleshoot F5 BIG-IP configs, logs and WAF policies, and generate BIG-IP troubleshooting labs.",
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
