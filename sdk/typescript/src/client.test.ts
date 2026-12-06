/**
 * Basic tests for MCPWardenClient using a globalThis fetch mock.
 * Run with: node dist/client.test.js
 */

import { MCPWardenClient, MCPWardenError } from "./index.js";

// ---------------------------------------------------------------------------
// Minimal fetch mock helpers
// ---------------------------------------------------------------------------

type FetchFn = (url: string | URL | Request, init?: RequestInit) => Promise<Response>;

const g = globalThis as Record<string, unknown>;

function mockFetch(payload: unknown, status = 200, contentType = "application/json"): FetchFn {
  const body = typeof payload === "string" ? payload : JSON.stringify(payload);
  return async (_url: string | URL | Request, _init?: RequestInit): Promise<Response> => {
    const headers = new Headers({ "content-type": contentType });
    return new Response(body, { status, headers });
  };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

async function testSessionsReturnsArray() {
  const data = [{ id: "s1", status: "active" }, { id: "s2", status: "idle" }];
  g["fetch"] = mockFetch(data);

  const client = new MCPWardenClient();
  const result = await client.sessions();

  console.assert(Array.isArray(result), "sessions() should return an array");
  console.assert(result.length === 2, "should have 2 sessions");
  console.assert(result[0].id === "s1", "first session id should be s1");
  console.log("PASS: test sessions returns array");
}

async function test401ThrowsMCPWardenError() {
  g["fetch"] = mockFetch("Unauthorized", 401, "text/plain");

  const client = new MCPWardenClient();
  let threw = false;
  try {
    await client.sessions();
  } catch (err) {
    if (err instanceof MCPWardenError) {
      console.assert(err.statusCode === 401, "statusCode should be 401");
      threw = true;
    }
  }
  console.assert(threw, "should have thrown MCPWardenError");
  console.log("PASS: test 401 throws MCPWardenError");
}

async function testGetPolicyReturnsString() {
  const toml = '[gateway]\nallow_all = false\n';
  g["fetch"] = mockFetch(toml, 200, "text/plain");

  const client = new MCPWardenClient();
  const result = await client.getPolicy();
  console.assert(typeof result === "string", "getPolicy() should return a string");
  console.assert(result.includes("gateway"), "should contain gateway section");
  console.log("PASS: test getPolicy returns string");
}

async function testHealthReturnsObject() {
  const data = { status: "ok", version: "1.1.0" };
  g["fetch"] = mockFetch(data);

  const client = new MCPWardenClient();
  const result = await client.health();
  console.assert(typeof result === "object" && result !== null, "health() should return an object");
  console.assert(result.status === "ok", "status should be ok");
  console.log("PASS: test health returns object");
}

async function testSetPolicyOk() {
  g["fetch"] = mockFetch({ ok: true });
  const client = new MCPWardenClient();
  const result = await client.setPolicy('[gateway]\n');
  console.assert(result.ok === true, "setPolicy should return { ok: true }");
  console.log("PASS: test setPolicy ok");
}

async function testCustomBaseUrlAndToken() {
  let capturedUrl = "";
  let capturedAuth = "";
  g["fetch"] = async (url: string | URL | Request, init?: RequestInit) => {
    capturedUrl = url.toString();
    capturedAuth = (init?.headers as Record<string, string>)?.["Authorization"] ?? "";
    const headers = new Headers({ "content-type": "application/json" });
    return new Response(JSON.stringify({ status: "ok" }), { status: 200, headers });
  };

  const client = new MCPWardenClient({ baseUrl: "http://example.com:9000", token: "tok123" });
  await client.health();

  console.assert(capturedUrl === "http://example.com:9000/api/v1/health", `unexpected URL: ${capturedUrl}`);
  console.assert(capturedAuth === "Bearer tok123", `unexpected auth: ${capturedAuth}`);
  console.log("PASS: test custom baseUrl and token");
}

// ---------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------

(async () => {
  await testSessionsReturnsArray();
  await test401ThrowsMCPWardenError();
  await testGetPolicyReturnsString();
  await testHealthReturnsObject();
  await testSetPolicyOk();
  await testCustomBaseUrlAndToken();
  console.log("\nAll tests passed.");
})().catch((err: unknown) => {
  console.error("Test failed:", err);
  throw err;
});
