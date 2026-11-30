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
  strip?: { known?: boolean; segments: StripSegment[]; truncated?: number };
}

export interface BlockRow {
  control: string;
  count: number;
  tools: string[];
  reasons: { text: string; count: number }[];
}

export interface EgressRow {
  host: string;
  count: number;
  sent?: number;
  allowed?: boolean | null;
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
  quarantine: Record<string, unknown>[];
}

export interface Health {
  ok: boolean;
  model_version?: number;
  version?: string;
  read_errors?: number;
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
  previous: Totals | null;
  series: SeriesPoint[];
  by_control: { control: string; count: number }[];
  tools: { tool: string; calls: number; blocked: number; asked: number }[];
  hosts: { host: string; count: number; allowed: boolean | null }[];
  profiles: string[];
  truncated: Record<string, number | boolean>;
}

export interface StatsParams {
  from: number;
  to: number;
  bucket: Bucket;
  profile: string;
}

export type ConnState = "connecting" | "connected" | "disconnected" | "unauthorized";
