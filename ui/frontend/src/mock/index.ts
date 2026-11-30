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
  };
}
