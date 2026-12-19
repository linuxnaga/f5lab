"use client";

import { Network } from "lucide-react";

import type { PublicSpec, TopologyNode } from "@/lib/types";
import { Panel } from "./Panel";

const W = 920;
const NODE_W = 170;
const NODE_H = 92;
const COLUMN_X: Record<TopologyNode["role"], number> = { client: 40, f5_bigip: W / 2 - NODE_W / 2, backend: W - 40 - NODE_W };
const ROLE_STYLE: Record<TopologyNode["role"], { stroke: string; fill: string; label: string }> = {
  client: { stroke: "#38bdf8", fill: "#0c4a6e33", label: "CLIENT" },
  f5_bigip: { stroke: "#f43f5e", fill: "#88133733", label: "BIG-IP VE" },
  backend: { stroke: "#34d399", fill: "#064e3b33", label: "BACKEND" },
};

function selfIps(doJson: Record<string, unknown>): Record<string, string> {
  const decl = (doJson.class === "DO" ? (doJson.declaration as Record<string, unknown>) : doJson) ?? {};
  const common = (decl.Common ?? {}) as Record<string, unknown>;
  const out: Record<string, string> = {};
  for (const value of Object.values(common)) {
    if (value && typeof value === "object" && (value as { class?: string }).class === "SelfIp") {
      const v = value as { vlan?: string; address?: string };
      if (v.vlan && v.address) out[v.vlan] = v.address;
    }
  }
  return out;
}

export function TopologyView({ spec }: { spec: PublicSpec }) {
  const columns: Record<string, TopologyNode[]> = { client: [], f5_bigip: [], backend: [] };
  spec.nodes.forEach((n) => columns[n.role].push(n));
  const rows = Math.max(...Object.values(columns).map((c) => c.length), 1);
  const H = Math.max(220, rows * (NODE_H + 70) + 40);
  const pos: Record<string, { x: number; y: number }> = {};
  for (const [role, nodes] of Object.entries(columns)) {
    nodes.forEach((n, i) => {
      const gap = H / (nodes.length + 1);
      pos[n.id] = { x: COLUMN_X[role as TopologyNode["role"]], y: gap * (i + 1) - NODE_H / 2 };
    });
  }
  const first = spec.nodes.find((n) => n.role === "f5_bigip")?.id;
  // Each BIG-IP has its own onboarding declaration, so its own self IPs.
  const selfsOf = (id: string | undefined) => selfIps((id && id !== first && spec.f5_payloads.peer_do_json?.[id]) || spec.f5_payloads.do_json);

  return (
    <Panel title="Topology" icon={<Network className="h-4 w-4 text-cyan-400" />}>
      <div className="overflow-x-auto">
        <svg viewBox={`0 0 ${W} ${H}`} className="min-w-[720px]" role="img" aria-label="Lab topology diagram">
          <text x={W / 2} y={18} textAnchor="middle" className="fill-slate-500 text-[10px]">
            mgmt 172.20.20.0/24
          </text>
          {spec.links.map((link, idx) => {
            const [a, b] = link.endpoints.map((e) => e.split(":")) as [string[], string[]];
            const pa = pos[a[0]];
            const pb = pos[b[0]];
            if (!pa || !pb) return null;
            const left = pa.x < pb.x ? { p: pa, ep: a } : { p: pb, ep: b };
            const right = pa.x < pb.x ? { p: pb, ep: b } : { p: pa, ep: a };
            const x1 = left.p.x + NODE_W;
            const y1 = left.p.y + NODE_H / 2;
            const x2 = right.p.x;
            const y2 = right.p.y + NODE_H / 2;
            const mx = (x1 + x2) / 2;
            const my = (y1 + y2) / 2;
            const impaired = link.impairment && (link.impairment.delay_ms || link.impairment.loss_percent || link.impairment.jitter_ms);
            const unit = [a[0], b[0]].find((id) => spec.nodes.some((n) => n.id === id && n.role === "f5_bigip"));
            const selfIp = link.vlan_name ? selfsOf(unit)[link.vlan_name] : undefined;
            if (pa.x === pb.x) {
              // Two units of a pair sit above each other: their own link runs straight down.
              const top = pa.y < pb.y ? pa : pb, low = pa.y < pb.y ? pb : pa, x = pa.x + NODE_W / 2, y = (top.y + NODE_H + low.y) / 2;
              return (
                <g key={idx}>
                  <line x1={x} y1={top.y + NODE_H} x2={x} y2={low.y} stroke="#64748b" strokeWidth={2} />
                  <text x={x + 8} y={y - 2} className="fill-slate-300 font-mono text-[10px]">{link.subnet}</text>
                  <text x={x + 8} y={y + 11} className="fill-slate-400 text-[10px]">VLAN {link.vlan_name ?? "-"}</text>
                </g>
              );
            }
            return (
              <g key={idx}>
                <line x1={x1} y1={y1} x2={x2} y2={y2} stroke={impaired ? "#f59e0b" : "#64748b"} strokeWidth={2} strokeDasharray={impaired ? "6 4" : undefined} />
                <text x={x1 + 6} y={y1 - 6} className="fill-cyan-300 font-mono text-[10px]">
                  {left.ep[1]}
                </text>
                <text x={x2 - 6} y={y2 - 6} textAnchor="end" className="fill-cyan-300 font-mono text-[10px]">
                  {right.ep[1]}
                </text>
                <text x={mx} y={my + 16} textAnchor="middle" className="fill-slate-300 font-mono text-[10px]">
                  {link.subnet}
                </text>
                <text x={mx} y={my + 30} textAnchor="middle" className="fill-slate-500 text-[10px]">
                  VLAN {link.vlan_name ?? "-"}
                </text>
                {selfIp && (
                  <text x={mx} y={my + 43} textAnchor="middle" className="fill-rose-300/80 font-mono text-[10px]">
                    self {selfIp}
                  </text>
                )}
                {impaired && link.impairment && (
                  <text x={mx} y={my - 10} textAnchor="middle" className="fill-amber-400 text-[10px]">
                    netem {link.impairment.delay_ms}ms ±{link.impairment.jitter_ms}ms {link.impairment.loss_percent}% loss
                  </text>
                )}
              </g>
            );
          })}
          {spec.nodes.map((n) => {
            const p = pos[n.id];
            const style = ROLE_STYLE[n.role];
            return (
              <g key={n.id} transform={`translate(${p.x},${p.y})`}>
                <rect width={NODE_W} height={NODE_H} rx={10} fill={style.fill} stroke={style.stroke} strokeWidth={1.5} />
                <text x={12} y={20} className="text-[9px] font-semibold tracking-widest" fill={style.stroke}>
                  {style.label}
                </text>
                <text x={12} y={40} className="fill-slate-100 text-[13px] font-semibold">
                  {n.id}
                </text>
                <text x={12} y={58} className="fill-slate-400 font-mono text-[10px]">
                  mgmt {n.mgmt_ip}
                </text>
                <text x={12} y={73} className="fill-slate-400 font-mono text-[10px]">
                  {n.data_ip ? `data ${n.data_ip}` : `${n.vcpu} vCPU · ${n.ram_mb / 1024} GB`}
                </text>
                {n.gateway && (
                  <text x={12} y={86} className="fill-slate-500 font-mono text-[9px]">
                    gw {n.gateway}
                  </text>
                )}
              </g>
            );
          })}
        </svg>
      </div>
    </Panel>
  );
}
