export type Module = "LTM" | "DNS" | "ASM_WAF" | "AFM" | "APM";
export type Difficulty = "Beginner" | "Intermediate" | "Expert";
export type Provider = "auto" | "openai" | "gemini" | "template";
export type HypervisorKind = "containerlab" | "eveng" | "proxmox" | "aws" | "bundle";
export type NodeRole = "client" | "f5_bigip" | "backend";

export interface LabMetadata {
  lab_id: string;
  title: string;
  module: Module;
  difficulty: Difficulty;
  symptom_description: string;
  estimated_minutes: number;
}

export interface TopologyNode {
  id: string;
  role: NodeRole;
  image: string;
  vcpu: number;
  ram_mb: number;
  mgmt_ip: string;
  data_ip: string | null;
  gateway: string | null;
}

export interface LinkImpairment {
  delay_ms: number;
  jitter_ms: number;
  loss_percent: number;
}

export interface TopologyLink {
  endpoints: [string, string];
  subnet: string;
  vlan_name: string | null;
  impairment: LinkImpairment | null;
}

export interface VerificationCheck {
  type: "http_status" | "icontrol_rest" | "tcp_connect";
  target: string;
  expected_value: string;
  description: string | null;
  source_node: string | null;
}

export interface PublicSpec {
  metadata: LabMetadata;
  tmos_version: string;
  nodes: TopologyNode[];
  links: TopologyLink[];
  f5_payloads: {
    do_json: Record<string, unknown>;
    as3_json: Record<string, unknown>;
    backend_fault_cmd: string | null;
  };
  verification_checks: VerificationCheck[];
  hint_count: number;
}

export type DeploymentStatus =
  | "pending"
  | "provisioning"
  | "configuring"
  | "ready"
  | "failed"
  | "destroying"
  | "destroyed";

export interface DeploymentState {
  lab_id: string;
  hypervisor: HypervisorKind;
  status: DeploymentStatus;
  mgmt_ips: Record<string, string>;
  console_targets: Record<string, string>;
  artifacts: Record<string, string>;
  log: string[];
  error: string | null;
}

export interface Solution {
  root_cause_explanation: string;
  remediation_steps: string[];
  fixed_as3_json: Record<string, unknown>;
}

export interface GenerationAttempt {
  attempt: number;
  ok: boolean;
  errors: string[];
}

export interface LabPayload {
  spec: PublicSpec;
  provider: string;
  hints: string[];
  solution: Solution | null;
  deployment: DeploymentState | null;
  connected: boolean;
  attempts?: GenerationAttempt[];
}

export interface Preset {
  label: string;
  module: Module;
  prompt: string;
}

export interface Meta {
  modules: Module[];
  difficulties: Difficulty[];
  tmos_versions: string[];
  presets: Preset[];
}

export interface HypervisorConnection {
  kind: HypervisorKind;
  host?: string;
  port?: number;
  username?: string;
  password?: string;
  ssh_private_key?: string;
  api_token?: string;
  verify_tls?: boolean;
  bigip_image?: string;
  linux_image?: string;
  node?: string;
  storage?: string;
  region?: string;
  aws_access_key_id?: string;
  aws_secret_access_key?: string;
  ssh_key_name?: string;
  local?: boolean;
  bigip_username?: string;
  bigip_password?: string;
}

export interface PreflightItem {
  name: string;
  ok: boolean;
  detail: string;
}

export interface PreflightResult {
  hypervisor: HypervisorKind;
  ok: boolean;
  checks: PreflightItem[];
}

export interface CheckResult {
  type: string;
  target: string;
  expected_value: string;
  actual_value: string;
  passed: boolean;
  description: string | null;
}

export interface VerificationReport {
  lab_id: string;
  passed: boolean;
  results: CheckResult[];
  checked_at: string;
}

export interface CatalogScenario {
  key: string;
  module: Module;
  difficulty: Difficulty;
  title: string;
  symptom: string;
  estimated_minutes: number;
  offline_ready: boolean;
}

export interface CatalogResponse {
  llm_available: boolean;
  scenarios: CatalogScenario[];
}
