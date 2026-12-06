// `?mock=<mode>` in the Vite dev server: fixtures instead of the server (which has no /api/v1/stats yet).
// Modes: normal | hostile | empty | zero | nostats | error | badshape
import { BAD, NetError, type Transport } from "@/lib/api";
import { buildModel, buildStats, buildWorld, hostilize, type MockMode } from "./fixtures";

const MODES: MockMode[] = ["normal", "hostile", "empty", "zero", "nostats", "error", "badshape"];

export function parseMode(v: string): MockMode {
  return (MODES as string[]).includes(v) ? (v as MockMode) : "normal";
}

const delay = (ms: number) => new Promise((r) => setTimeout(r, ms));

export function createMockTransport(raw: string): Transport {
  const mode = parseMode(raw === "1" ? "normal" : raw);
  const world = buildWorld(Date.now() / 1000, mode === "hostile");
  return {
    async model() {
      await delay(120);
      if (mode === "error") throw new NetError(500);
      if (mode === "badshape") throw new NetError(BAD);
      const m = buildModel(world, mode);
      if (mode === "hostile") m.sessions = m.sessions.map((s) => ({ ...s, anchor: s.anchor ?? "" }));
      return m;
    },
    async stats(p) {
      await delay(250);
      if (mode === "error") throw new NetError(500);
      if (mode === "nostats") throw new NetError(404);
      if (mode === "badshape") throw new NetError(BAD);
      if (mode === "empty") {
        const s = buildStats({ ...world, events: [] }, p, mode);
        return { ...s, previous: null };
      }
      const s = buildStats(world, p, mode);
      return mode === "hostile" ? hostilize(s) : s;
    },
    async health() {
      return { ok: true, model_version: 1, version: "mock", read_errors: 0 };
    },
    // the pages below read events, the policy and the inbox: small fixtures, enough to see the pages in the dev server
    async sessionPage(sid, cursor, limit) {
      await delay(60);
      if (mode === "error") throw new NetError(500);
      const evs = world.events.filter((e) => e.sid === sid).sort((a, b) => a.t - b.t);
      const start = evs[0]?.t ?? 0;
      const rows = evs.map((e, i) => ({
        seq: i + 1, anchor: `s-${sid}-${i + 1}`, ts: e.t, rel_ms: Math.round((e.t - start) * 1000),
        kind: e.outcome === "blocked" ? "call_blocked" : "call_allowed", group: "call", label: e.outcome === "blocked" ? "Call blocked" : "Call allowed",
        tool: e.tool, outcome: e.outcome, control: e.control, reason: e.outcome === "blocked" ? "Example reason" : "", labels: [], labels_before: [], mode: "",
      }));
      const page = rows.slice(cursor, cursor + limit);
      return { events: page, next_cursor: cursor + page.length, truncated: cursor + page.length < rows.length };
    },
    async policy() {
      await delay(60);
      if (mode === "error") throw new NetError(500);
      return { known: false } as const;
    },
    async inbox() {
      throw new NetError(404);
    },
    async addServer() {
      throw new NetError(405);
    },
    async updateGateway() {
      throw new NetError(405);
    },
    async updateControls() {
      throw new NetError(405);
    },
    async addProfile() {
      throw new NetError(405);
    },
    async updateProfile() {
      throw new NetError(405);
    },
    async updateServer() {
      throw new NetError(405);
    },
    async deleteServer() {
      throw new NetError(405);
    },
    async deleteProfile() {
      throw new NetError(405);
    },
    async addToolPolicy() {
      throw new NetError(405);
    },
    async updateToolPolicy() {
      throw new NetError(405);
    },
    async clients() {
      await delay(80);
      return {
        clients: [
          { id: "claude-desktop", name: "Claude Desktop", configs: [
            { path: "/Users/demo/Library/Application Support/Claude/claude_desktop_config.json", exists: true, readable: true, total_servers: 3, gateway_servers: 2 },
          ]},
          { id: "claude-code", name: "Claude Code", configs: [
            { path: "/Users/demo/.claude.json", exists: false, readable: false, total_servers: 0, gateway_servers: 0 },
          ]},
          { id: "cursor", name: "Cursor", configs: [
            { path: "/Users/demo/.cursor/mcp.json", exists: true, readable: true, total_servers: 1, gateway_servers: 1 },
          ]},
          { id: "vscode", name: "VS Code", configs: [
            { path: "/Users/demo/Library/Application Support/Code/User/mcp.json", exists: false, readable: false, total_servers: 0, gateway_servers: 0 },
          ]},
        ],
      };
    },
    async checkClientPath(path: string) {
      await delay(60);
      // mock: treat any path ending in .json as "found" with 1 server
      const found = path.endsWith(".json");
      return { path, exists: found, readable: found, total_servers: found ? 1 : 0, gateway_servers: 0 };
    },
    async loadCustomClients() {
      return [];
    },
    async saveCustomClients() {
      // no-op in mock
    },
    async decide() {
      throw new NetError(404);
    },
  };
}
