export type Module = "LTM" | "DNS" | "ASM_WAF" | "AFM" | "APM";
export type Difficulty = "Beginner" | "Intermediate" | "Expert";
export type Provider = "auto" | "openai" | "gemini" | "claude" | "ollama" | "template";
/** Which AI providers the backend has set up. */
export type Llm = Partial<Record<"openai" | "gemini" | "claude" | "ollama", boolean>>;
export const PROVIDERS: [keyof Llm, string][] = [["openai", "OpenAI"], ["gemini", "Gemini"], ["claude", "Claude"], ["ollama", "Ollama"]];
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
  type: "http_status" | "icontrol_rest" | "tcp_connect" | "ha_state" | "apm_logon";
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
    peer_do_json?: Record<string, Record<string, unknown>>;
    as3_json: Record<string, unknown>;
    backend_fault_cmd: string | null;
  };
  verification_checks: VerificationCheck[];
  hint_count: number;
  practice_only?: boolean;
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
  started_at?: string | null;
  solved_at?: string | null;
  wrong_attempts?: number;
  score?: Score | null;
  exam?: { id: string; ends_at: string; answers: number; answers_max: number } | null;
  /** Labs from your own config: what differs from the original. */
  notes?: string[];
  /** What the simulation says about the lab. */
  verified?: "yes" | "wrong" | "unknown";
  verify_note?: string;
}

export interface TutorTurn {
  role: "user" | "assistant";
  text: string;
}

export interface Explanation {
  verdict: "right" | "partly" | "wrong";
  feedback: string;
  missing: string[];
}

export interface Debrief {
  helped: string[];
  detours: string[];
  faster_route: string[];
  next_time: string;
}

export interface IncidentPreview {
  text: string;
  replaced: { kind: string; from: string; to: string }[];
}

export interface Score {
  points: number;
  gave_up: boolean;
  minutes: number | null;
  lost: { why: string; points: number }[];
}

export interface LabRow {
  lab_id: string;
  title: string;
  module: Module;
  difficulty: Difficulty;
  status: DeploymentStatus | "generated";
  hypervisor: HypervisorKind | null;
  provider: string;
  created_at: string;
  started_at: string | null;
  solved_at: string | null;
  score: Score | null;
  exam_id: string | null;
  learner?: string;
  practice_only?: boolean;
}

export interface LearningPaths {
  next: { key: string; title: string; why: string } | null;
  paths: { id: string; title: string; about: string; done: number; steps: { key: string; title: string; module: Module; difficulty: Difficulty; minutes: number; best: number | null }[] }[];
}

export interface Standing {
  learner: string;
  state: "new" | "working" | "done";
  late: boolean;
  last: string | null;
  points: number | null;
  labs: { number: number; lab_id: string | null; state: "new" | "working" | "solved" | "shown"; points: number | null; wrong: number; hints: number }[];
  exam: { id: string; over: boolean; ends_at: string; answered: number; count: number; percent: number | null; passed: boolean | null } | null;
}
interface AssignmentHead {
  id: string;
  title: string;
  note: string;
  kind: "labs" | "exam";
  due_at: string;
  overdue: boolean;
  minutes: number | null;
  count: number;
  created_at: string;
}
interface AssignedLab { number: number; title: string; module: string; difficulty: string; minutes: number }
export interface MyAssignment extends AssignmentHead {
  labs: (AssignedLab & Standing["labs"][number])[];
  standing: Pick<Standing, "state" | "late" | "points" | "exam">;
}
export interface ClassAssignment extends AssignmentHead {
  everyone: boolean;
  labs: AssignedLab[];
  rows: Standing[];
  done: number;
  working: number;
}

export interface ClassRow extends Summary {
  learner: string;
  modules: Record<string, number | null>;
  last: string | null;
  exams: { percent: number; passed: boolean; module: string; started_at: string }[];
}

export interface Summary {
  started: number;
  solved: number;
  gave_up: number;
  average: number | null;
  minutes: number | null;
}

export interface Progress {
  total: Summary;
  modules: Record<string, Summary>;
  difficulties: Record<string, Summary>;
}

/** One BIG-IP's configuration, written out without deploying it. */
export interface Box {
  node: string;
  config: string;
  policies: { name: string; text: string }[];
  /** Simulated `tmsh show` output; empty when the lab cannot be simulated. */
  state?: string;
}

export interface PracticeObject {
  id: string;
  name: string;
  kind: string;
  node: string;
  settings: { name: string; value: string; set: boolean }[];
}

export interface Practice {
  started_at: string;
  boxes: Box[];
  facts: string[];
  objects: PracticeObject[];
  console?: { nodes: { node: string; prompt: string }[] } | null;
  total: number | null;
  found: number;
}

export interface DiagnosisResult {
  recorded: boolean;
  lab: LabPayload;
  answers_left?: number;
  object_ok?: boolean;
  setting_ok?: boolean;
  value?: "match" | "differs" | "not_given";
  again?: boolean;
  found?: number;
  total?: number;
  solved?: boolean;
}

export interface Review {
  start: Box[];
  official: Box[];
  mine: Box[] | null;
  snapshots: string[];
}

export interface Exam {
  id: string;
  module: string;
  minutes: number;
  started_at: string;
  ends_at: string;
  over: boolean;
  solved?: number;
  percent?: number;
  passed?: boolean;
  pass_percent?: number;
  finished_at?: string;
  labs: {
    lab_id: string;
    title: string;
    module: string;
    difficulty: string;
    answers: number;
    answers_max?: number;
    solved?: boolean;
    root_cause?: string;
    your_answers?: { object: string; setting: string; right: boolean }[];
  }[];
}

export interface OwnVirtual {
  name: string;
  service: string;
  port: number | null;
  reason: string;
  notes: string[];
  faults: { key: string; title: string; difficulty: Difficulty }[];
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
  warning?: boolean;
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
  /** Kept from an AI lab, in your own catalog. */
  saved?: boolean;
}

export interface CatalogResponse {
  llm_available: boolean;
  scenarios: CatalogScenario[];
}
