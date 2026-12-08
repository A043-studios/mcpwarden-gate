import type { AuditEntry, CostSummary, HealthStatus, Session, Stats } from "./types.js";

export { MCPWardenError } from "./error.js";
export type { AuditEntry, CostSummary, HealthStatus, Session, Stats };

import { MCPWardenError } from "./error.js";

interface ClientOptions {
  baseUrl?: string;
  token?: string;
}

export class MCPWardenClient {
  private readonly baseUrl: string;
  private readonly token: string | undefined;

  constructor(options: ClientOptions = {}) {
    this.baseUrl = (options.baseUrl ?? "http://localhost:4433").replace(/\/$/, "");
    this.token = options.token;
  }

  // ------------------------------------------------------------------
  // Internal helper
  // ------------------------------------------------------------------

  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
  ): Promise<T> {
    const url = this.baseUrl + path;
    const headers: Record<string, string> = {
      Accept: "application/json, text/plain, */*",
    };
    if (this.token) {
      headers["Authorization"] = `Bearer ${this.token}`;
    }

    let bodyInit: BodyInit | undefined;
    if (body !== undefined) {
      if (typeof body === "string") {
        headers["Content-Type"] = "text/plain";
        bodyInit = body;
      } else {
        headers["Content-Type"] = "application/json";
        bodyInit = JSON.stringify(body);
      }
    }

    const resp = await fetch(url, { method, headers, body: bodyInit });

    if (!resp.ok) {
      const text = await resp.text().catch(() => resp.statusText);
      throw new MCPWardenError(text || resp.statusText, resp.status);
    }

    const ct = resp.headers.get("content-type") ?? "";
    if (ct.includes("json")) {
      return (await resp.json()) as T;
    }
    return (await resp.text()) as unknown as T;
  }

  // ------------------------------------------------------------------
  // Sessions
  // ------------------------------------------------------------------

  sessions(): Promise<Session[]> {
    return this.request<Session[]>("GET", "/api/v1/sessions");
  }

  session(sid: string): Promise<Session> {
    return this.request<Session>("GET", `/api/v1/sessions/${encodeURIComponent(sid)}`);
  }

  // ------------------------------------------------------------------
  // Audit
  // ------------------------------------------------------------------

  auditLog(limit = 100): Promise<AuditEntry[]> {
    return this.request<AuditEntry[]>("GET", `/api/v1/audit?limit=${limit}`);
  }

  // ------------------------------------------------------------------
  // Policy
  // ------------------------------------------------------------------

  getPolicy(): Promise<string> {
    return this.request<string>("GET", "/api/v1/policy");
  }

  setPolicy(toml: string): Promise<{ ok: boolean }> {
    return this.request<{ ok: boolean }>("POST", "/api/v1/policy", toml);
  }

  // ------------------------------------------------------------------
  // Cost / Health / Stats
  // ------------------------------------------------------------------

  cost(): Promise<CostSummary> {
    return this.request<CostSummary>("GET", "/api/v1/cost");
  }

  health(): Promise<HealthStatus> {
    return this.request<HealthStatus>("GET", "/api/v1/health");
  }

  stats(): Promise<Stats> {
    return this.request<Stats>("GET", "/api/v1/stats");
  }
}
