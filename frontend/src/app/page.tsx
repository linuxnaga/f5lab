import type { Metadata } from "next";

export const metadata: Metadata = {
  title: { absolute: "F5 Toolkit" },
  description: "Read, check and troubleshoot F5 BIG-IP configs, logs and WAF policies in the browser.",
};

// The Start page is rendered by ToolkitShell in the root layout, which keeps every tab alive.
export default function StartRoute() {
  return null;
}
