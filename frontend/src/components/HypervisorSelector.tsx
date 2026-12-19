"use client";

import { AlertTriangle, CheckCircle2, ChevronDown, Cloud, Download, Loader2, Network, Plug, Server, Boxes, XCircle } from "lucide-react";
import { useState, type ReactNode } from "react";

import { api } from "@/lib/api";
import type { HypervisorConnection, HypervisorKind, PreflightResult } from "@/lib/types";
import { Panel, inputClass } from "./Panel";

interface Card {
  kind: HypervisorKind;
  label: string;
  blurb: string;
  icon: ReactNode;
}

const CARDS: Card[] = [
  { kind: "containerlab", label: "Containerlab", blurb: "vrnetlab BIG-IP VE + Linux containers", icon: <Boxes className="h-5 w-5" /> },
  { kind: "eveng", label: "EVE-NG", blurb: "REST API, QEMU bigip template", icon: <Network className="h-5 w-5" /> },
  { kind: "proxmox", label: "Proxmox VE", blurb: "Terraform bpg/proxmox clones", icon: <Server className="h-5 w-5" /> },
  { kind: "aws", label: "AWS", blurb: "Terraform VPC + Marketplace AMI", icon: <Cloud className="h-5 w-5" /> },
  { kind: "bundle", label: "Download ZIP Bundle", blurb: "Offline .clab.yml, tfvars, DO/AS3, verify.sh", icon: <Download className="h-5 w-5" /> },
];

type FieldKey = keyof HypervisorConnection;

interface Field {
  key: FieldKey;
  label: string;
  placeholder?: string;
  type?: "text" | "password" | "textarea" | "number" | "checkbox";
}

const BIGIP_LOGIN: Field[] = [
  { key: "bigip_username", label: "BIG-IP admin user", placeholder: "admin" },
  { key: "bigip_password", label: "BIG-IP admin password", type: "password", placeholder: "F5LabForge!2026" },
];

const FIELDS: Record<HypervisorKind, Field[]> = {
  containerlab: [
    { key: "local", label: "Run on the LabForge API host", type: "checkbox" },
    { key: "host", label: "Linux host", placeholder: "clab.example.net" },
    { key: "port", label: "SSH port", type: "number", placeholder: "22" },
    { key: "username", label: "SSH user", placeholder: "labuser" },
    { key: "password", label: "SSH / sudo password", type: "password" },
    { key: "ssh_private_key", label: "SSH private key", type: "textarea", placeholder: "-----BEGIN OPENSSH PRIVATE KEY-----" },
    { key: "bigip_image", label: "BIG-IP image", placeholder: "vrnetlab/f5_bigip-ve:17.5.1" },
    { key: "linux_image", label: "Linux image override", placeholder: "ghcr.io/srl-labs/network-multitool:latest" },
    ...BIGIP_LOGIN,
  ],
  eveng: [
    { key: "host", label: "EVE-NG URL", placeholder: "https://eve.example.net" },
    { key: "username", label: "EVE-NG user", placeholder: "admin" },
    { key: "password", label: "EVE-NG password", type: "password" },
    { key: "verify_tls", label: "Verify TLS certificate", type: "checkbox" },
    { key: "bigip_image", label: "BIG-IP image folder", placeholder: "bigip-17.5.1" },
    { key: "linux_image", label: "Linux image (qemu folder or docker image)", placeholder: "linux-ubuntu-22.04-server" },
    ...BIGIP_LOGIN,
  ],
  proxmox: [
    { key: "host", label: "Proxmox host", placeholder: "pve.example.net" },
    { key: "port", label: "API port", type: "number", placeholder: "8006" },
    { key: "api_token", label: "API token", type: "password", placeholder: "terraform@pve!labforge=xxxxxxxx" },
    { key: "node", label: "Node", placeholder: "pve" },
    { key: "storage", label: "Storage", placeholder: "local-lvm" },
    { key: "bigip_image", label: "BIG-IP template VM ID", placeholder: "9000" },
    { key: "linux_image", label: "Linux cloud-init template VM ID", placeholder: "9001" },
    { key: "username", label: "SSH user (snippet upload)", placeholder: "root" },
    { key: "password", label: "SSH password", type: "password" },
    { key: "ssh_private_key", label: "SSH private key for lab nodes", type: "textarea" },
    { key: "verify_tls", label: "Verify TLS certificate", type: "checkbox" },
    ...BIGIP_LOGIN,
  ],
  aws: [
    { key: "region", label: "Region", placeholder: "us-east-1" },
    { key: "aws_access_key_id", label: "Access key ID", placeholder: "AKIA…" },
    { key: "aws_secret_access_key", label: "Secret access key", type: "password" },
    { key: "ssh_key_name", label: "EC2 key pair (optional)", placeholder: "my-keypair" },
    { key: "ssh_private_key", label: "SSH private key", type: "textarea" },
    { key: "bigip_image", label: "BIG-IP AMI name filter", placeholder: "F5 BIGIP-17.5.1* PAYG-Good 25Mbps*" },
    ...BIGIP_LOGIN,
  ],
  bundle: [],
};

export function HypervisorSelector({
  connection,
  onChange,
  labId,
}: {
  connection: HypervisorConnection;
  onChange: (c: HypervisorConnection) => void;
  /** The open lab: the test then also checks what this lab needs. */
  labId?: string;
}) {
  const [drawerOpen, setDrawerOpen] = useState(true);
  const [testing, setTesting] = useState(false);
  const [result, setResult] = useState<PreflightResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const select = (kind: HypervisorKind) => {
    onChange({ kind, local: kind === "containerlab" ? connection.local : undefined });
    setResult(null);
    setError(null);
    setDrawerOpen(kind !== "bundle");
  };

  const update = (key: FieldKey, value: string | boolean) => {
    const parsed = key === "port" ? (value === "" ? undefined : Number(value)) : value;
    onChange({ ...connection, [key]: parsed });
  };

  const test = async () => {
    setTesting(true);
    setError(null);
    try {
      setResult(await api.preflight(connection, labId));
    } catch (e) {
      setResult(null);
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setTesting(false);
    }
  };

  const fields = FIELDS[connection.kind].filter(
    (f) => !(connection.kind === "containerlab" && connection.local && ["host", "port", "username", "password", "ssh_private_key"].includes(f.key)),
  );

  return (
    <Panel title="Hypervisor" icon={<Server className="h-4 w-4 text-cyan-400" />}>
      <div role="radiogroup" className="grid grid-cols-1 gap-2 sm:grid-cols-2">
        {CARDS.map((card) => {
          const active = connection.kind === card.kind;
          return (
            <button
              key={card.kind}
              role="radio"
              aria-checked={active}
              type="button"
              onClick={() => select(card.kind)}
              className={`flex items-start gap-3 rounded-lg border p-3 text-left transition ${
                active ? "border-cyan-500 bg-cyan-500/10" : "border-slate-800 bg-slate-950/50 hover:border-slate-600"
              } ${card.kind === "bundle" ? "sm:col-span-2" : ""}`}
            >
              <span className={active ? "text-cyan-300" : "text-slate-400"}>{card.icon}</span>
              <span>
                <span className="block text-sm font-semibold text-slate-100">{card.label}</span>
                <span className="block text-[11px] text-slate-400">{card.blurb}</span>
              </span>
            </button>
          );
        })}
      </div>

      {connection.kind !== "bundle" && (
        <div className="mt-4 rounded-lg border border-slate-800 bg-slate-950/60">
          <button
            type="button"
            onClick={() => setDrawerOpen((o) => !o)}
            className="flex w-full items-center justify-between px-3 py-2 text-xs font-semibold uppercase tracking-wider text-slate-400"
          >
            Connection details
            <ChevronDown className={`h-4 w-4 transition-transform ${drawerOpen ? "rotate-180" : ""}`} />
          </button>
          <div className={`grid overflow-hidden transition-all duration-300 ${drawerOpen ? "grid-rows-[1fr]" : "grid-rows-[0fr]"}`}>
            <div className="min-h-0">
              <div className="grid grid-cols-1 gap-3 px-3 pb-3 sm:grid-cols-2">
                {fields.map((f) => {
                  const raw = connection[f.key];
                  if (f.type === "checkbox") {
                    return (
                      <label key={f.key} className="flex items-center gap-2 text-xs text-slate-300 sm:col-span-2">
                        <input
                          type="checkbox"
                          checked={Boolean(raw)}
                          onChange={(e) => update(f.key, e.target.checked)}
                          className="h-4 w-4 accent-cyan-500"
                        />
                        {f.label}
                      </label>
                    );
                  }
                  return (
                    <div key={f.key} className={f.type === "textarea" ? "sm:col-span-2" : ""}>
                      <label className="mb-1 block text-[11px] font-medium text-slate-400">{f.label}</label>
                      {f.type === "textarea" ? (
                        <textarea
                          rows={3}
                          className={`${inputClass} font-mono text-xs`}
                          placeholder={f.placeholder}
                          value={(raw as string | undefined) ?? ""}
                          onChange={(e) => update(f.key, e.target.value)}
                        />
                      ) : (
                        <input
                          type={f.type ?? "text"}
                          className={inputClass}
                          placeholder={f.placeholder}
                          value={raw === undefined || raw === null ? "" : String(raw)}
                          onChange={(e) => update(f.key, e.target.value)}
                          autoComplete="off"
                        />
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        </div>
      )}

      <button
        type="button"
        onClick={test}
        disabled={testing}
        className="mt-4 flex w-full items-center justify-center gap-2 rounded-lg border border-cyan-700 bg-cyan-950/50 px-4 py-2 text-sm font-semibold text-cyan-100 hover:bg-cyan-900/50 disabled:opacity-60"
      >
        {testing ? <Loader2 className="h-4 w-4 animate-spin" /> : <Plug className="h-4 w-4" />}
        {labId ? "Test connection and this lab" : "Test Hypervisor Connection"}
      </button>

      {error && <p className="mt-3 rounded-md border border-rose-800 bg-rose-950/40 p-2 text-xs text-rose-200">{error}</p>}
      {result && (
        <ul className="mt-3 space-y-1.5">
          {result.checks.map((c) => (
            <li key={c.name} className="flex items-start gap-2 text-xs">
              {c.warning ? (
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" aria-label="Check this" />
              ) : c.ok ? (
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
              ) : (
                <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" />
              )}
              <span>
                <span className="font-mono text-slate-300">{c.name}</span>
                <span className="text-slate-400"> · {c.detail}</span>
              </span>
            </li>
          ))}
          <li className={`pt-1 text-xs font-semibold ${result.ok ? "text-emerald-300" : "text-amber-300"}`}>
            {result.ok ? "Preflight passed" : "Preflight found problems"}
          </li>
        </ul>
      )}
    </Panel>
  );
}
