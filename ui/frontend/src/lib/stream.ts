// The event stream carries hints only ("something changed", docs/SPEC-ui.md B3); every datum comes from the
// checked endpoints. Read with fetch and a ReadableStream. Reconnects with backoff (at most 30 s).
import { streamInit } from "./api";
import type { ConnState } from "./types";

export interface Hint {
  changed: boolean;
  chain_ok: boolean;
  rewritten: boolean;
  inbox?: { pending: number };
  read_errors?: number;
}

export interface StreamHandlers {
  state(name: ConnState, retryInMs: number): void;
  hint(hint: Hint): void;
}

export function cleanHint(raw: unknown, rewritten: boolean): Hint {
  const out: Hint = { changed: true, chain_ok: true, rewritten };
  if (!raw || typeof raw !== "object") return out;
  const r = raw as Record<string, unknown>;
  out.chain_ok = r.chain_ok !== false;
  if (r.rewritten === true) out.rewritten = true;
  const inbox = r.inbox as { pending?: unknown } | undefined;
  if (inbox && typeof inbox === "object" && Number.isInteger(inbox.pending) && (inbox.pending as number) >= 0) {
    out.inbox = { pending: inbox.pending as number };
  }
  if (Number.isInteger(r.read_errors)) out.read_errors = r.read_errors as number;
  return out;
}

const WATCHDOG_MS = 45000; // the server sends a heartbeat every 15 s

export function startStream(handlers: StreamHandlers): { stop(): void } {
  let stopped = false;
  let attempt = 0;
  let ctrl: AbortController | null = null;
  let dog: ReturnType<typeof setTimeout> | null = null;

  const arm = () => {
    if (dog !== null) clearTimeout(dog);
    dog = setTimeout(() => ctrl?.abort(), WATCHDOG_MS);
  };

  const block = (text: string) => {
    let name = "";
    let data = "";
    for (const line of text.split("\n")) {
      if (line.startsWith("event:")) name = line.slice(6).trim();
      else if (line.startsWith("data:")) data += line.slice(5).trim();
    }
    if (name !== "update" && name !== "rewritten") return; // heartbeat and the unknown
    let parsed: unknown = null;
    try {
      parsed = JSON.parse(data);
    } catch {
      return;
    }
    attempt = 0;
    handlers.state("connected", 0);
    handlers.hint(cleanHint(parsed, name === "rewritten"));
  };

  async function once() {
    ctrl = new AbortController();
    handlers.state("connecting", 0);
    const res = await fetch("/api/v1/stream", streamInit(ctrl.signal));
    if (res.status === 401) {
      stopped = true;
      handlers.state("unauthorized", 0);
      return;
    }
    if (!res.ok || !res.body) throw new Error("status");
    const reader = res.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buf = "";
    arm();
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      arm();
      buf += decoder.decode(value, { stream: true });
      if (buf.length > 65536) throw new Error("too much"); // no end of event in sight: a broken stream
      let i = buf.indexOf("\n\n");
      while (i >= 0) {
        block(buf.slice(0, i));
        buf = buf.slice(i + 2);
        i = buf.indexOf("\n\n");
      }
    }
  }

  async function loop() {
    while (!stopped) {
      try {
        await once();
      } catch {
        /* retried below */
      }
      if (dog !== null) {
        clearTimeout(dog);
        dog = null;
      }
      if (stopped) return;
      attempt += 1;
      const base = Math.min(30000, 1000 * 2 ** Math.min(attempt, 5));
      const wait = Math.min(30000, Math.round(base * (0.8 + Math.random() * 0.4)));
      handlers.state("disconnected", wait);
      await new Promise((resolve) => setTimeout(resolve, wait));
    }
  }

  void loop();
  return {
    stop() {
      stopped = true;
      ctrl?.abort();
    },
  };
}
