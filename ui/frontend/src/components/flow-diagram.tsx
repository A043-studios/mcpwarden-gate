import { useEffect, useRef, useCallback } from "react";
import type { Stats } from "@/lib/types";

interface Props {
  servers: string[];
  stats: Stats | null;
  recentEvent?: { tool: string; outcome: string } | null;
}

interface Particle {
  id: number;
  from: { x: number; y: number };
  to: { x: number; y: number };
  color: string;
  startTime: number;
  duration: number;
}

interface Label {
  id: number;
  x: number;
  y: number;
  text: string;
  color: string;
  startTime: number;
}

let _pid = 0;

export function FlowDiagram({ servers, stats: _stats, recentEvent }: Props) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const particlesRef = useRef<Particle[]>([]);
  const labelsRef = useRef<Label[]>([]);
  const rafRef = useRef<number>(0);
  const nodesRef = useRef<{
    claude: { x: number; y: number };
    gate: { x: number; y: number };
    servers: { x: number; y: number; name: string }[];
  }>({ claude: { x: 0, y: 0 }, gate: { x: 0, y: 0 }, servers: [] });

  const draw = useCallback(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const dpr = window.devicePixelRatio || 1;
    // CSS dimensions (what layout uses)
    const W = canvas.clientWidth || canvas.width / dpr;
    const H = canvas.clientHeight || canvas.height / dpr;

    ctx.save();
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, W, H);

    const { claude, gate, servers: srvNodes } = nodesRef.current;

    // Draw connections
    ctx.strokeStyle = "rgba(148, 163, 184, 0.4)";
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.moveTo(claude.x, claude.y);
    ctx.lineTo(gate.x, gate.y);
    ctx.stroke();
    for (const srv of srvNodes) {
      ctx.beginPath();
      ctx.moveTo(gate.x, gate.y);
      ctx.lineTo(srv.x, srv.y);
      ctx.stroke();
    }

    // Draw Claude node
    ctx.fillStyle = "#3b82f6";
    ctx.beginPath();
    ctx.arc(claude.x, claude.y, 24, 0, Math.PI * 2);
    ctx.fill();
    ctx.fillStyle = "#fff";
    ctx.font = "bold 11px sans-serif";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText("Claude", claude.x, claude.y);

    // Draw gateway node
    ctx.fillStyle = "#6366f1";
    const r = ctx as unknown as { roundRect: (x: number, y: number, w: number, h: number, r: number) => void };
    if (typeof r.roundRect === "function") {
      ctx.beginPath();
      r.roundRect(gate.x - 54, gate.y - 20, 108, 40, 8);
      ctx.fill();
    } else {
      ctx.fillRect(gate.x - 54, gate.y - 20, 108, 40);
    }
    ctx.fillStyle = "#fff";
    ctx.font = "bold 10px sans-serif";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText("mcpwarden-gate", gate.x, gate.y);

    // Draw server nodes
    for (const srv of srvNodes) {
      ctx.fillStyle = "#64748b";
      ctx.beginPath();
      ctx.arc(srv.x, srv.y, 20, 0, Math.PI * 2);
      ctx.fill();
      const short = srv.name.length > 8 ? srv.name.slice(0, 7) + "…" : srv.name;
      ctx.fillStyle = "#fff";
      ctx.font = "10px sans-serif";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText(short, srv.x, srv.y);
      ctx.fillStyle = "rgba(100,116,139,0.9)";
      ctx.font = "9px sans-serif";
      ctx.fillText(srv.name.length > 10 ? srv.name.slice(0, 9) + "…" : srv.name, srv.x, srv.y + 30);
    }

    // Animate particles
    const now = performance.now();
    particlesRef.current = particlesRef.current.filter((p) => now - p.startTime < p.duration);
    for (const p of particlesRef.current) {
      const t = (now - p.startTime) / p.duration;
      const x = p.from.x + (p.to.x - p.from.x) * t;
      const y = p.from.y + (p.to.y - p.from.y) * t;
      ctx.fillStyle = p.color;
      ctx.globalAlpha = 1 - t * 0.4;
      ctx.beginPath();
      ctx.arc(x, y, 5, 0, Math.PI * 2);
      ctx.fill();
      ctx.globalAlpha = 1;
    }

    // Draw event labels (e.g. "blocked · tool_name")
    labelsRef.current = labelsRef.current.filter((l) => now - l.startTime < 1600);
    for (const lbl of labelsRef.current) {
      const age = (now - lbl.startTime) / 1600;
      const alpha = age < 0.2 ? age / 0.2 : age > 0.7 ? 1 - (age - 0.7) / 0.3 : 1;
      ctx.globalAlpha = alpha;
      const pad = 6;
      ctx.font = "bold 10px sans-serif";
      ctx.textAlign = "left";
      ctx.textBaseline = "middle";
      const tw = ctx.measureText(lbl.text).width;
      ctx.fillStyle = lbl.color;
      if (typeof r.roundRect === "function") {
        ctx.beginPath();
        r.roundRect(lbl.x - pad, lbl.y - 10, tw + pad * 2, 20, 4);
        ctx.fill();
      } else {
        ctx.fillRect(lbl.x - pad, lbl.y - 10, tw + pad * 2, 20);
      }
      ctx.fillStyle = "#fff";
      ctx.fillText(lbl.text, lbl.x, lbl.y);
      ctx.globalAlpha = 1;
    }

    ctx.restore();

    if (particlesRef.current.length > 0 || labelsRef.current.length > 0) {
      rafRef.current = requestAnimationFrame(draw);
    }
  }, []);

  // Layout nodes using CSS pixel dimensions (HiDPI-aware)
  const layout = useCallback(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const dpr = window.devicePixelRatio || 1;
    const cssW = canvas.clientWidth;
    const cssH = canvas.clientHeight;
    if (!cssW || !cssH) return;
    // Update backing store to match physical pixels
    if (canvas.width !== Math.round(cssW * dpr) || canvas.height !== Math.round(cssH * dpr)) {
      canvas.width = Math.round(cssW * dpr);
      canvas.height = Math.round(cssH * dpr);
    }
    const W = cssW;
    const H = cssH;
    const cy = H / 2;
    const srvCount = servers.length || 1;
    nodesRef.current = {
      claude: { x: W * 0.12, y: cy },
      gate: { x: W / 2, y: cy },
      servers: servers.map((name, i) => ({
        x: W * 0.88,
        y: H * 0.15 + (i / (srvCount - 1 || 1)) * H * 0.70,
        name,
      })),
    };
    draw();
  }, [servers, draw]);

  // ResizeObserver: relayout when container size changes (responsive + initial render)
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ro = new ResizeObserver(() => layout());
    ro.observe(canvas);
    layout(); // immediate
    return () => ro.disconnect();
  }, [layout]);

  useEffect(() => {
    if (!recentEvent) return;
    const { gate, servers: srvNodes, claude } = nodesRef.current;
    const color =
      recentEvent.outcome === "call_allowed" ? "#22c55e"
      : recentEvent.outcome === "call_blocked" ? "#ef4444"
      : recentEvent.outcome === "call_failed" ? "#f97316"
      : "#3b82f6";
    particlesRef.current.push({
      id: _pid++,
      from: claude,
      to: gate,
      color,
      startTime: performance.now(),
      duration: 400,
    });
    const target = srvNodes[Math.floor(Math.random() * Math.max(srvNodes.length, 1))];
    if (target) {
      particlesRef.current.push({
        id: _pid++,
        from: gate,
        to: target,
        color,
        startTime: performance.now() + 200,
        duration: 400,
      });
    }
    // Show event label on blocked/failed events
    if (recentEvent.outcome === "call_blocked" || recentEvent.outcome === "call_failed") {
      const short = recentEvent.tool.length > 20 ? recentEvent.tool.slice(0, 19) + "…" : recentEvent.tool;
      const label = recentEvent.outcome === "call_blocked" ? `blocked · ${short}` : `failed · ${short}`;
      labelsRef.current.push({
        id: _pid++,
        x: gate.x - 50,
        y: gate.y - 36,
        text: label,
        color,
        startTime: performance.now() + 300,
      });
    }
    cancelAnimationFrame(rafRef.current);
    rafRef.current = requestAnimationFrame(draw);
  }, [recentEvent, draw]);

  useEffect(() => () => cancelAnimationFrame(rafRef.current), []);

  const canvasHeight = Math.max(180, 60 + servers.length * 50);

  return (
    <canvas
      ref={canvasRef}
      style={{ width: "100%", height: `${canvasHeight}px`, display: "block" }}
      aria-hidden="true"
    />
  );
}
