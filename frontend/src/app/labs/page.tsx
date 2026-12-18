import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "LabForge AI",
  description: "Generate F5 BIG-IP troubleshooting labs and deploy them to Proxmox or AWS.",
};

// The tool itself is rendered by ToolkitShell in the root layout, which keeps it alive across tabs.
export default function LabForgePage() {
  return null;
}
