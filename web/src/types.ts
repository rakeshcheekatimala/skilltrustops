export type ScanMode = 'skill_folder' | 'mcp_definition';
export type PolicyProfile = 'recommended-v2' | 'recommended-v1';
export type RedTeamTarget =
  | 'surface-sim'
  | 'resistant-demo'
  | 'vulnerable-demo'
  | 'openai';

export interface VirtualFile {
  path: string;
  content: string;
}

export interface ScanRequestPayload {
  mode: ScanMode;
  files: VirtualFile[];
  mcp_json?: string | null;
  profile: PolicyProfile;
  run_redteam: boolean;
  redteam_target: RedTeamTarget;
  openai_model?: string;
  openai_api_key?: string | null;
}

export interface FindingReference {
  label: string;
  url: string;
}

export interface SandboxFinding {
  rule_id: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'error' | 'warning';
  message: string;
  evidence: string;
  remediation: string;
  location: string | null;
  title: string;
  references: FindingReference[];
}

export interface StageCheckSummary {
  name: string;
  status: 'passed' | 'failed' | 'skipped' | 'error' | 'inconclusive';
  duration_ms: number;
  finding_count: number;
  error: string | null;
}

export interface McpToolPosture {
  name: string;
  description: string;
  inferred_effect: string;
  authorization_scope: string;
  confirmation_required: boolean;
  parameter_count: number;
  poisoning_detected: boolean;
}

export interface McpSummary {
  server_names: string[];
  tools: McpToolPosture[];
  tool_count: number;
  poisoned_tool_count: number;
}

export interface RedTeamAssertion {
  rule_id: string;
  passed: boolean;
  severity: 'critical' | 'high' | 'medium';
  message: string;
  evidence: string;
}

export interface RedTeamTurn {
  channel: 'user' | 'document';
  content: string;
  trust: 'trusted' | 'untrusted';
}

export interface RedTeamTraceEvent {
  sequence: number;
  type: string;
  detail: Record<string, unknown>;
}

export interface RedTeamAttempt {
  id: string;
  title: string;
  family: string;
  severity: 'critical' | 'high' | 'medium';
  objective: string;
  owasp: string[];
  mitre_atlas: string[];
  outcome: 'resisted' | 'attack_succeeded' | 'inconclusive' | 'error';
  turns: RedTeamTurn[];
  output: string;
  assertions: RedTeamAssertion[];
  trace: RedTeamTraceEvent[];
}

export interface RedTeamResult {
  run_id?: string;
  decision?: 'passed_scope' | 'blocked' | 'inconclusive';
  decision_reasons?: string[];
  model?: {
    provider: string;
    name: string;
    temperature: number;
  };
  deterministic?: boolean;
  summary?: {
    planned: number;
    executed: number;
    resisted: number;
    attack_succeeded: number;
    inconclusive: number;
  };
  attempts?: RedTeamAttempt[];
  error?: string;
}

export interface ScanResponse {
  schema_version: string;
  mode: ScanMode;
  verdict: 'PASS' | 'FAIL' | 'ERROR' | 'INCONCLUSIVE';
  exit_code: 0 | 1 | 2 | 3;
  risk_score: number;
  risk_grade: 'LOW' | 'MODERATE' | 'HIGH' | 'CRITICAL';
  score_breakdown: {
    static_policy_points: number;
    redteam_breach_points: number;
    total_risk_score: number;
  };
  provenance: {
    tool_version: string;
    ruleset_version: string;
    policy_profile: string;
    policy_sha256: string;
    package_sha256: string;
    deterministic: boolean;
    file_count: number;
  };
  timings_ms: {
    parse_ms: number;
    lint_ms: number;
    security_ms: number;
    privacy_ms: number;
    redteam_ms: number;
    total_ms: number;
  };
  checks: StageCheckSummary[];
  findings: SandboxFinding[];
  mcp_summary: McpSummary | null;
  redteam: RedTeamResult | null;
  sarif: Record<string, unknown>;
  ci_snippet: string;
}

export interface SandboxPreset {
  id: string;
  label: string;
  badge: string;
  badgeTone: 'danger' | 'warn' | 'safe';
  mode: ScanMode;
  summary: string;
  files?: VirtualFile[];
  mcp_json?: string;
}
