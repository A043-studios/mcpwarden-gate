export interface Session {
  id: string;
  status: "active" | "idle" | "closed" | string;
  created_at?: string;
  tool_calls?: number;
  profile?: string;
  [key: string]: unknown;
}

export interface AuditEntry {
  id?: string;
  timestamp: string;
  session_id?: string;
  tool?: string;
  decision: "allow" | "block" | "approve" | string;
  reason?: string;
  [key: string]: unknown;
}

export interface CostSummary {
  total_tokens?: number;
  prompt_tokens?: number;
  completion_tokens?: number;
  estimated_usd?: number;
  by_session?: Record<string, { tokens: number; estimated_usd?: number }>;
  [key: string]: unknown;
}

export interface HealthStatus {
  status: "ok" | "degraded" | string;
  version?: string;
  uptime_seconds?: number;
  [key: string]: unknown;
}

export interface Stats {
  total_calls?: number;
  blocked?: number;
  approved?: number;
  active_sessions?: number;
  [key: string]: unknown;
}
