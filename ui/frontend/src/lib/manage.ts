// Client for the --manage write layer: CSRF, proposals, server management, tool testing.
// All write requests need a bearer token (from api.ts) and the manage CSRF value.
import { getJson, postJson, deleteJson, NetError } from "./api";

const CSRF_SHAPE = /^[A-Za-z0-9_-]{8,64}$/;
let csrfManage = "";

async function getCsrfManage(): Promise<string> {
  if (csrfManage) return csrfManage;
  const r = await getJson("/api/v1/manage/csrf");
  const v = r !== null && typeof r === "object" ? (r as { csrf?: unknown }).csrf : undefined;
  if (typeof v !== "string" || !CSRF_SHAPE.test(v)) throw new NetError(-1);
  csrfManage = v;
  return csrfManage;
}

function clearCsrf() {
  csrfManage = "";
}

/** True when the server is running with --manage (i.e. the CSRF endpoint exists). */
export async function checkManageEnabled(): Promise<boolean> {
  try {
    await getCsrfManage();
    return true;
  } catch {
    return false;
  }
}

async function withCsrf<T>(fn: (csrf: string) => Promise<T>): Promise<T> {
  const csrf = await getCsrfManage();
  try {
    return await fn(csrf);
  } catch (e) {
    if (e instanceof NetError && e.status === 403) clearCsrf(); // stale CSRF: re-fetch next time
    throw e;
  }
}

/** POST to a /api/v1/servers/* endpoint with CSRF. */
export async function serversPost(path: string, body: unknown): Promise<unknown> {
  return withCsrf((csrf) => postJson(path, body, { "X-MWG-CSRF": csrf }));
}

/** POST to a /api/v1/manage/* endpoint with CSRF. */
export async function managePost(path: string, body: unknown): Promise<unknown> {
  return withCsrf((csrf) => postJson(path, body, { "X-MWG-CSRF": csrf }));
}

/** DELETE to a /api/v1/* endpoint with CSRF. */
export async function manageDelete(path: string): Promise<unknown> {
  return withCsrf((csrf) => deleteJson(path, { "X-MWG-CSRF": csrf }));
}
