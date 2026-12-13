import { useEffect, useRef, useCallback, useMemo } from "react";
import type { Stats } from "@/lib/types";

interface Props {
  servers: string[];
  clients?: string[];
  stats: Stats | null;
  recentEvent?: { tool: string; outcome: string } | null;
}

// Cubic bezier: p0=start, p1=cp1, p2=cp2, p3=end
type BezierPath = [
  [number, number],
  [number, number],
  [number, number],
  [number, number],
];

interface Particle {
  id: number;
  path: BezierPath;
  color: string;
  alpha: number;
  size: number;
  startTime: number;
  duration: number;
}

let _pid = 0;

const DEMO_SERVERS = ["github", "filesystem", "browser", "search"];
const DEMO_CLIENTS = ["Claude Desktop", "Cursor", "VS Code"];

type RRCtx = CanvasRenderingContext2D & { roundRect?: (x: number, y: number, w: number, h: number, r: number) => void };

function getThemeColors() {
  const dark = document.documentElement.getAttribute("data-theme") === "dark";
  return {
    line:         dark ? "rgba(255,255,255,0.09)" : "rgba(0,0,0,0.10)",
    nodeBg:       dark ? "#1c1b19"                : "#ffffff",
    nodeBorder:   dark ? "#484440"                : "#cdc8c0",
    nodeText:     dark ? "#c8c2bb"                : "#2a2825",
    labelText:    dark ? "rgba(255,255,255,0.28)" : "rgba(0,0,0,0.30)",
    centerBg:     "#0b0b0b",
    centerBorder: dark ? "#3a3733"                : "#0b0b0b",
    idleParticle: dark ? "rgba(255,255,255,0.40)" : "rgba(0,0,0,0.26)",
  };
}

function bezierAt(t: number, path: BezierPath): [number, number] {
  const [p0, p1, p2, p3] = path;
  const mt = 1 - t;
  return [
    mt*mt*mt*p0[0] + 3*mt*mt*t*p1[0] + 3*mt*t*t*p2[0] + t*t*t*p3[0],
    mt*mt*mt*p0[1] + 3*mt*mt*t*p1[1] + 3*mt*t*t*p2[1] + t*t*t*p3[1],
  ];
}

function makePath(x0: number, y0: number, x1: number, y1: number): BezierPath {
  const pull = Math.abs(x1 - x0) * 0.44;
  const dir  = x1 > x0 ? 1 : -1;
  return [
    [x0, y0],
    [x0 + dir * pull, y0],
    [x1 - dir * pull, y1],
    [x1, y1],
  ];
}

export function FlowDiagram({ servers: serversProp, clients: clientsProp, recentEvent }: Props) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const particlesRef = useRef<Particle[]>([]);
  const rafRef = useRef<number>(0);

  const servers = useMemo(
    () => (serversProp.length > 0 ? serversProp.slice(0, 6) : DEMO_SERVERS),
    [serversProp],
  );
  const clients = useMemo(
    () => ((clientsProp?.length ?? 0) > 0 ? clientsProp!.slice(0, 4) : DEMO_CLIENTS),
    [clientsProp],
  );

  const nodesRef = useRef<{
    gate: { x: number; y: number };
    srvNodes: { x: number; y: number; name: string }[];
    cliNodes: { x: number; y: number; name: string }[];
  }>({ gate: { x: 0, y: 0 }, srvNodes: [], cliNodes: [] });

  const draw = useCallback(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d") as RRCtx | null;
    if (!ctx) return;
    const dpr = window.devicePixelRatio || 1;
    const W = canvas.clientWidth;
    const H = canvas.clientHeight;
    const C = getThemeColors();

    ctx.save();
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, W, H);

    const { gate, srvNodes, cliNodes } = nodesRef.current;

    /* ── bezier connection paths ── */
    ctx.strokeStyle = C.line;
    ctx.lineWidth = 1.5;
    for (const n of [...srvNodes, ...cliNodes]) {
      const [p0, p1, p2, p3] = makePath(n.x, n.y, gate.x, gate.y);
      ctx.beginPath();
      ctx.moveTo(p0[0], p0[1]);
      ctx.bezierCurveTo(p1[0], p1[1], p2[0], p2[1], p3[0], p3[1]);
      ctx.stroke();
    }

    /* ── column labels ── */
    ctx.font = "500 9px system-ui,-apple-system,sans-serif";
    ctx.fillStyle = C.labelText;
    ctx.textBaseline = "top";
    const cli0 = cliNodes[0];
    const srv0 = srvNodes[0];
    if (cli0) { ctx.textAlign = "center"; ctx.fillText("CLIENTS", cli0.x, 6); }
    if (srv0) { ctx.textAlign = "center"; ctx.fillText("MCP SERVERS", srv0.x, 6); }

    /* ── pill nodes ── */
    const drawNode = (x: number, y: number, label: string) => {
      const short = label.length > 14 ? label.slice(0, 13) + "…" : label;
      ctx.font = "500 11px system-ui,-apple-system,sans-serif";
      const tw = ctx.measureText(short).width;
      const pw = Math.max(tw + 26, 76); const ph = 30;
      ctx.fillStyle = C.nodeBg;
      ctx.strokeStyle = C.nodeBorder;
      ctx.lineWidth = 1;
      ctx.beginPath();
      if (ctx.roundRect) ctx.roundRect(x - pw/2, y - ph/2, pw, ph, 7);
      else ctx.rect(x - pw/2, y - ph/2, pw, ph);
      ctx.fill(); ctx.stroke();
      ctx.fillStyle = C.nodeText;
      ctx.textAlign = "center"; ctx.textBaseline = "middle";
      ctx.fillText(short, x, y);
    };

    for (const n of [...srvNodes, ...cliNodes]) drawNode(n.x, n.y, n.name);

    /* ── gateway center ── */
    const gs = 58; const gr = 10;
    ctx.fillStyle = C.centerBg;
    ctx.strokeStyle = C.centerBorder;
    ctx.lineWidth = 1;
    ctx.beginPath();
    if (ctx.roundRect) ctx.roundRect(gate.x - gs/2, gate.y - gs/2, gs, gs, gr);
    else ctx.rect(gate.x - gs/2, gate.y - gs/2, gs, gs);
    ctx.fill(); ctx.stroke();
    ctx.fillStyle = "#ffffff";
    ctx.font = "bold 12px system-ui,-apple-system,sans-serif";
    ctx.textAlign = "center"; ctx.textBaseline = "middle";
    ctx.fillText("A+43", gate.x, gate.y - 8);
    ctx.fillStyle = "rgba(255,255,255,0.4)";
    ctx.font = "9px system-ui,-apple-system,sans-serif";
    ctx.fillText("gateway", gate.x, gate.y + 8);

    /* ── particles along bezier paths ── */
    const now = performance.now();
    particlesRef.current = particlesRef.current.filter(p => now - p.startTime < p.duration + 50);
    let hasActive = false;
    for (const p of particlesRef.current) {
      const elapsed = now - p.startTime;
      if (elapsed < 0) { hasActive = true; continue; }
      const t = Math.min(elapsed / p.duration, 1);
      const e = t < 0.5 ? 4*t*t*t : 1 - Math.pow(-2*t+2, 3)/2;
      const [x, y] = bezierAt(e, p.path);
      const a = t < 0.1 ? t/0.1 : t > 0.85 ? (1-t)/0.15 : 1;
      ctx.globalAlpha = a * p.alpha;
      ctx.fillStyle = p.color;
      ctx.beginPath();
      ctx.arc(x, y, p.size, 0, Math.PI * 2);
      ctx.fill();
      ctx.globalAlpha = 1;
      if (t < 1) hasActive = true;
    }

    ctx.restore();
    if (hasActive) rafRef.current = requestAnimationFrame(draw);
  }, []);

  const kick = useCallback(() => {
    cancelAnimationFrame(rafRef.current);
    rafRef.current = requestAnimationFrame(draw);
  }, [draw]);

  const spawnParticle = useCallback(
    (path: BezierPath, color: string, alpha: number, size: number, delay = 0) => {
      particlesRef.current.push({
        id: _pid++, path, color, alpha, size,
        startTime: performance.now() + delay,
        duration: 820 + Math.random() * 380,
      });
      kick();
    },
    [kick],
  );

  const layout = useCallback(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const dpr = window.devicePixelRatio || 1;
    const cssW = canvas.clientWidth;
    const cssH = canvas.clientHeight;
    if (!cssW || !cssH) return;
    if (canvas.width !== Math.round(cssW * dpr) || canvas.height !== Math.round(cssH * dpr)) {
      canvas.width = Math.round(cssW * dpr);
      canvas.height = Math.round(cssH * dpr);
    }
    const sc = servers.length; const cc = clients.length;
    const topPad = 0.14; const botRange = 0.72;
    nodesRef.current = {
      gate: { x: cssW / 2, y: cssH / 2 },
      srvNodes: servers.map((name, i) => ({
        x: cssW * 0.81,
        y: cssH * topPad + (i / Math.max(sc - 1, 1)) * cssH * botRange,
        name,
      })),
      cliNodes: clients.map((name, i) => ({
        x: cssW * 0.19,
        y: cssH * topPad + (i / Math.max(cc - 1, 1)) * cssH * botRange,
        name,
      })),
    };
    draw();
  }, [servers, clients, draw]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ro = new ResizeObserver(() => layout());
    ro.observe(canvas);
    layout();
    return () => ro.disconnect();
  }, [layout]);

  useEffect(() => {
    const mo = new MutationObserver(() => { cancelAnimationFrame(rafRef.current); rafRef.current = requestAnimationFrame(draw); });
    mo.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    return () => mo.disconnect();
  }, [draw]);

  /* idle particles */
  useEffect(() => {
    const spawn = () => {
      const { gate, srvNodes, cliNodes } = nodesRef.current;
      if (!gate.x) return;
      const toServer = Math.random() > 0.4;
      const pool = toServer ? srvNodes : cliNodes;
      if (!pool.length) return;
      const target = pool[Math.floor(Math.random() * pool.length)];
      if (!target) return;
      const C = getThemeColors();
      const path = toServer
        ? makePath(gate.x, gate.y, target.x, target.y)
        : makePath(target.x, target.y, gate.x, gate.y);
      spawnParticle(path, C.idleParticle, 1, 2.5);
    };
    const id = setInterval(spawn, 520);
    setTimeout(spawn, 60);
    setTimeout(spawn, 320);
    setTimeout(spawn, 680);
    setTimeout(spawn, 980);
    return () => clearInterval(id);
  }, [spawnParticle]);

  /* real call events */
  useEffect(() => {
    if (!recentEvent) return;
    const { gate, srvNodes, cliNodes } = nodesRef.current;
    const color =
      recentEvent.outcome === "call_allowed" ? "#22c55e"
      : recentEvent.outcome === "call_blocked" ? "#ef4444"
      : recentEvent.outcome === "call_failed"  ? "#f97316"
      : "#3b82f6";
    const src = cliNodes[Math.floor(Math.random() * Math.max(cliNodes.length, 1))] ?? { x: gate.x - 80, y: gate.y };
    spawnParticle(makePath(src.x, src.y, gate.x, gate.y), color, 1, 4);
    const tgt = srvNodes[Math.floor(Math.random() * Math.max(srvNodes.length, 1))];
    if (tgt) spawnParticle(makePath(gate.x, gate.y, tgt.x, tgt.y), color, 1, 4, 300);
  }, [recentEvent, spawnParticle]);

  useEffect(() => () => cancelAnimationFrame(rafRef.current), []);

  const h = Math.max(280, Math.max(servers.length, clients.length) * 56 + 80);

  return (
    <canvas
      ref={canvasRef}
      style={{ width: "100%", height: `${h}px`, display: "block" }}
      aria-hidden="true"
    />
  );
}
