import { createContext, useCallback, useContext, useEffect, useState } from "react";

export type ToastType = "ok" | "error" | "warn";

interface ToastEntry {
  id: number;
  msg: string;
  type: ToastType;
}

interface ToastCtx {
  show: (msg: string, type?: ToastType | string) => void;
  clear: () => void;
}

const Ctx = createContext<ToastCtx>({ show: () => {}, clear: () => {} });

export function useToast(): ToastCtx {
  return useContext(Ctx);
}

let _id = 0;

const BG: Record<ToastType, string> = {
  ok: "var(--ok-bg)",
  error: "var(--bad-bg)",
  warn: "var(--warn-bg)",
};
const FG: Record<ToastType, string> = {
  ok: "var(--ok)",
  error: "var(--bad)",
  warn: "var(--warn)",
};
const BORDER_COLOR: Record<ToastType, string> = {
  ok: "var(--ok)",
  error: "var(--bad)",
  warn: "var(--warn)",
};

function ToastItem({ entry, onDismiss }: { entry: ToastEntry; onDismiss: (id: number) => void }) {
  useEffect(() => {
    const timer = setTimeout(() => onDismiss(entry.id), 4000);
    return () => clearTimeout(timer);
  }, [entry.id, onDismiss]);

  return (
    <div
      role="alert"
      aria-live="polite"
      style={{
        display: "flex",
        alignItems: "flex-start",
        gap: "0.5rem",
        padding: "0.625rem 0.875rem",
        borderRadius: "var(--radius)",
        border: `1px solid ${BORDER_COLOR[entry.type]}`,
        background: BG[entry.type],
        color: FG[entry.type],
        fontSize: "0.875rem",
        boxShadow: "0 2px 8px rgba(0,0,0,0.12)",
        maxWidth: "20rem",
        wordBreak: "break-word",
      }}
    >
      <span style={{ flex: 1 }}>{entry.msg}</span>
      <button
        type="button"
        aria-label="Schließen"
        onClick={() => onDismiss(entry.id)}
        style={{
          background: "none",
          border: "none",
          cursor: "pointer",
          color: "inherit",
          lineHeight: 1,
          padding: 0,
          fontSize: "1rem",
          opacity: 0.6,
        }}
      >
        ×
      </button>
    </div>
  );
}

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = useState<ToastEntry[]>([]);

  const dismiss = useCallback((id: number) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const show = useCallback((msg: string, type?: ToastType | string) => {
    const resolved: ToastType = type === "error" || type === "warn" ? type : "ok";
    setToasts((prev) => {
      const next: ToastEntry[] = [...prev, { id: _id++, msg, type: resolved }];
      return next.length > 3 ? next.slice(next.length - 3) : next;
    });
  }, []);

  const clear = useCallback(() => setToasts([]), []);

  return (
    <Ctx.Provider value={{ show, clear }}>
      {children}
      <div
        aria-label="Benachrichtigungen"
        style={{
          position: "fixed",
          top: "1rem",
          right: "1rem",
          zIndex: 9999,
          display: "flex",
          flexDirection: "column",
          gap: "0.5rem",
          pointerEvents: toasts.length === 0 ? "none" : "auto",
        }}
      >
        {toasts.map((t) => (
          <ToastItem key={t.id} entry={t} onDismiss={dismiss} />
        ))}
      </div>
    </Ctx.Provider>
  );
}
