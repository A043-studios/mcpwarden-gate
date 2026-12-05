// Tests for server card OAuth badge, sandbox badge rendering on the Servers page.
import TestRenderer, { act, type ReactTestRenderer } from "react-test-renderer";
import { afterEach, describe, expect, it } from "vitest";
import type { Dashboard } from "@/hooks/use-dashboard";
import { de } from "@/i18n/de";
import type { PolicyServer } from "@/lib/types";
import { ServersPage } from "@/pages/servers";
import { textOf } from "@/test/helpers";

const S = de.serversPage;

function makeServer(overrides: Partial<PolicyServer> = {}): PolicyServer {
  return {
    name: "test-server",
    trust: "internal",
    start: ["node", "index.js"],
    env_names: [],
    env_passthrough: [],
    tools: [],
    ...overrides,
  };
}

function dash(servers: PolicyServer[], configEditable = false) {
  const policyView = {
    known: true,
    source_sha256: "abc",
    egress_allow: [],
    controls: {},
    limits: { max_calls: 1000, max_calls_per_tool: 100, max_rejected: 10, approval_timeout: 60 },
    initial_labels: [],
    servers,
    profiles: [],
  };
  const d = {
    model: { summary: {} },
    dataEpoch: 1,
    transport: { policy: () => Promise.resolve(policyView), addServer: () => Promise.resolve() },
    fail: () => {},
    reload: () => {},
    configEditable,
    inbox: { enabled: false, requests: [], invalid: 0, error: 0 },
  } as unknown as Dashboard;
  return d;
}

const settle = async () => { await act(async () => { await new Promise((r) => setTimeout(r, 20)); }); };

let current: ReactTestRenderer | null = null;
async function mount(servers: PolicyServer[]): Promise<ReactTestRenderer> {
  const d = dash(servers);
  await act(async () => { current = TestRenderer.create(<ServersPage d={d} />); });
  await settle();
  return current as unknown as ReactTestRenderer;
}
afterEach(() => { act(() => { current?.unmount(); }); current = null; });

describe("server card badges", () => {
  it("renders an OAuth badge when oauth_client_id is set", async () => {
    const r = await mount([makeServer({ oauth_client_id: "my-client", oauth_logged_in: false })]);
    expect(textOf(r.root)).toContain(S.oauthBadge);
  });

  it("shows OAuth Connected status when oauth_logged_in is true", async () => {
    const r = await mount([makeServer({ oauth_client_id: "my-client", oauth_logged_in: true })]);
    const t = textOf(r.root);
    expect(t).toContain(S.oauthBadge);
    expect(t).toContain(S.oauthConnected);
  });

  it("shows OAuth Login required status when oauth_logged_in is false", async () => {
    const r = await mount([makeServer({ oauth_client_id: "my-client", oauth_logged_in: false })]);
    expect(textOf(r.root)).toContain(S.oauthLoginRequired);
  });

  it("renders a Sandboxed badge when sandbox is not 'none'", async () => {
    const r = await mount([makeServer({ sandbox: "auto" })]);
    expect(textOf(r.root)).toContain(S.sandboxBadge);
  });

  it("does not render a Sandboxed badge when sandbox is 'none'", async () => {
    const r = await mount([makeServer({ sandbox: "none" })]);
    expect(textOf(r.root)).not.toContain(S.sandboxBadge);
  });

  it("does not render any OAuth badge when oauth_client_id is absent", async () => {
    const r = await mount([makeServer()]);
    expect(textOf(r.root)).not.toContain(S.oauthBadge);
  });
});
