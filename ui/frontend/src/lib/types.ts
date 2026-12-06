// Types of the dashboard API (docs/SPEC-ui.md B3, docs/SPEC-ui2.md part 3). What the server sends is checked
// at run time (validate.ts) before any component reads it: these types describe the checked shape.

export type SessionState = "open" | "stale" | "ended" | string;

export interface Finding {
  code: string;
  severity: "problem" | "warning" | string;
  text: string;
  detail?: string;
}

export interface Chain {
  ok: boolean;
  ordered: Finding[];
  unparsable?: number;
  has_v1?: boolean;
  policy_hashes?: string[];
  live_check?: string;
  live_checked_at?: number;
  reset_count?: number;
  loading?: boolean;
  stale_model?: boolean;
}

export interface Summary {
  sessions: number;
  calls: number;
  allowed: number;
  blocked: number;
  asked: number;
  stamped: number;
  granted: number;
  first_ts?: number | null;
  last_ts?: number | null;
  unvouched_rows?: number;
  sessions_unvouched?: number;
  by_kind?: Record<string, number>;
  truncated: Record<string, number>;
}

export interface StripSegment {
  from_seq: number;
  to_seq: number;
  state: string;
  labels?: string[];
}

export interface SessionRow {
  sid: string;
  anchor?: string;
  file?: string;
  state: SessionState;
  start_ts: number | null;
  end_ts: number | null;
  profile?: string;
  events: number;
  calls: number;
  blocked: number;
  asked: number;
  stamped: number;
  granted: number;
  labels_end?: string[] | null;
  rule_of_two_seq: number | null;
  flow_trigger_seq?: number | null;
  flow_trigger_control?: string | null;
  flow_trigger_in_view?: boolean | null;
  policy_sha256?: string | null;
  lock_sha256?: string | null;
  gateway_version?: string | null;
  events_truncated?: number;
  strip?: { known?: boolean; segments: StripSegment[]; truncated?: number };
}

export interface BlockRow {
  control: string;
  count: number;
  tools: string[];
  tools_truncated?: number;
  reasons: { text: string; count: number }[];
  reasons_truncated?: number;
}

export interface EgressRow {
  host: string;
  count: number;
  sent?: number;
  allowed?: boolean | null;
  first?: { sid: string; seq: number | null } | null;
}

export interface QuarantineRow {
  sid?: string;
  seq?: number | null;
  kind?: string;
  server?: string;
  tool?: string;
  reason?: string;
}

/** Names only (no paths) of the log and the policy file the server was started with. */
export interface ModelSource {
  log_name: string;
  policy_name: string | null;
}

export interface ApprovalRow {
  control: string;
  asked: number;
  granted: number;
  stamped: number;
  rate_percent?: number | null;
  fatigue?: boolean;
  unreviewed?: boolean;
}

export interface Model {
  model_version: 1;
  origin?: { kind: string; sha256?: string };
  chain: Chain;
  summary: Summary;
  sessions: SessionRow[];
  blocks: BlockRow[];
  egress: EgressRow[];
  approvals: ApprovalRow[];
  quarantine: QuarantineRow[];
  source?: ModelSource;
}

// ---- /api/v1/sessions/<sid>
export interface EventRow {
  seq: number | null;
  anchor: string; // "" when the log's anchor is not a valid one
  ts: number | null;
  rel_ms: number | null;
  kind: string;
  group: string;
  label: string;
  tool: string;
  outcome: string;
  control: string;
  reason: string;
  labels: string[] | null; // null: not logged
  labels_before: string[] | null;
  mode: string;
  duration_ms: number | null; // null: not measured (non-tool events, server-not-running)
}

export interface EventPage {
  events: Record<string, unknown>[];
  next_cursor: number;
  truncated: boolean;
}

// ---- /api/v1/policy
export interface PolicyTool {
  name: string;
  effect: string | null;
  labels: string[] | null;
  recipient_args: string[];
  path_args?: string[];
  owner_reply_ok?: boolean;
  recipient_args_truncated?: number;
  path_args_truncated?: number;
}
export interface PolicyServer {
  name: string;
  trust: string;
  program?: string;
  start: string[];
  start_truncated?: number;
  env_names: string[];
  env_passthrough: string[];
  tools: PolicyTool[];
  tools_truncated?: number;
  oauth_client_id?: string;
  oauth_logged_in?: boolean;
  sandbox?: string;
}
export interface PolicyProfile {
  name: string;
  allow: string[];
  allow_truncated?: number;
}
export type PolicyView =
  | { known: false }
  | {
      known: true;
      source_sha256?: string;
      owner?: string;
      egress_allow: string[];
      egress_allow_truncated?: number;
      controls: Record<string, unknown>;
      limits: { max_calls: number; max_calls_per_tool: number; max_rejected: number; approval_timeout: number };
      initial_labels: string[];
      servers: PolicyServer[];
      servers_truncated?: number;
      profiles: PolicyProfile[];
      profiles_truncated?: number;
      webhook_url?: string | null;
      webhook_events?: string[];
      otel_endpoint?: string | null;
      otel_service_name?: string | null;
      size_truncated?: boolean;
    };

// ---- /api/v1/inbox (only with --inbox), as the page keeps it after checking
export interface InboxDest {
  raw: string;
  effective: string;
  host: string;
  kind: string;
  flags: string[];
}
export interface InboxRequest {
  id: string; // 32 hex digits (checked)
  tool: string;
  control: string;
  reason: string;
  labels: string[];
  names: string[];
  message: string;
  foreign: string[];
  hidden: string[];
  dests: InboxDest[];
  destTotal: number;
  preview: [string, string][];
  more: number;
  remaining: number; // seconds left at the moment `at`
  at: number; // performance.now() when `remaining` was true: the time left counts from here
}
export interface InboxState {
  enabled: boolean;
  requests: InboxRequest[];
  invalid: number;
  error: number; // 0: none; else the status (BAD for an unreadable answer)
}

export interface Health {
  ok: boolean;
  model_version?: number;
  version?: string;
  read_errors?: number;
  config_editable?: boolean;
  role?: string;
}

// ---- /api/v1/stats
export type Bucket = "hour" | "day" | "week";

export interface Totals {
  sessions: number;
  calls: number;
  allowed: number;
  blocked: number;
  asked: number;
  granted: number;
  denied: number;
  stamped: number;
  unknown: number;
  failed: number;
  foreign_destinations: number;
}

export interface SeriesPoint {
  t: number;
  allowed: number;
  blocked: number;
  asked: number;
  unknown: number;
  failed: number;
}

export interface Stats {
  stats_version: 1;
  range: { from: number; to: number; bucket: Bucket; buckets: number };
  totals: Totals;
  totals_untimed?: Partial<Totals>;
  /** Why rows are untimed (rows counted in totals_untimed): no time at all, not a time, or a time before 2000 / after tomorrow. */
  untimed_reasons?: { missing: number; invalid: number; implausible: number };
  /** 0 when the answer is current; else how many seconds old the answer is (the server serves a young one again). */
  stats_age_s?: number;
  previous: Totals | null;
  series: SeriesPoint[];
  by_control: { control: string; count: number }[];
  /** `error`: calls may be too high by this much (Space-Saving); absent: exact. */
  tools: { tool: string; calls: number; blocked: number; asked: number; error?: number; duration_p50_ms?: number; duration_p95_ms?: number }[];
  hosts: { host: string; count: number; allowed: boolean | null; error?: number }[];
  profiles: string[];
  /** O2: per-client call counts in the current window, sorted by calls desc. */
  by_client: { client: string; calls: number; allowed: number; blocked: number; quota_exceeded: number }[];
  truncated: Record<string, number | boolean>;
}

export interface StatsParams {
  from: number;
  to: number;
  bucket: Bucket;
  profile: string;
}

export type ConnState = "connecting" | "connected" | "disconnected" | "unauthorized";

// ---- /api/v1/clients
export interface ClientConfig {
  path: string;
  exists: boolean;
  readable: boolean;
  total_servers: number;
  gateway_servers: number;
}
export interface ClientInfo {
  id: string;
  name: string;
  configs: ClientConfig[];
}
export interface ClientsData {
  clients: ClientInfo[];
}
