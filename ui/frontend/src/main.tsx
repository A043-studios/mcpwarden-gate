import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import "./index.css";
import type { Transport } from "./lib/api";

// Fixtures exist only in the Vite dev server: `import.meta.env.DEV` is replaced by `false` in the production
// build, the branch is removed and the dynamic import with it (scripts/finalize-build.mjs checks the bundle).
async function start() {
  const el = document.getElementById("root");
  if (!el) return;
  let transport: Transport | undefined;
  let mock: string | undefined;
  if (import.meta.env.DEV) {
    const m = new URLSearchParams(window.location.search).get("mock");
    if (m !== null) {
      const mod = await import("./mock");
      transport = mod.createMockTransport(m);
      mock = m;
    }
  }
  createRoot(el).render(
    <StrictMode>
      <App transport={transport} mock={mock} />
    </StrictMode>,
  );
}

void start();
