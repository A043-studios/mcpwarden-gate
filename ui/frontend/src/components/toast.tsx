// Stub — replaced by the toast worker with the full implementation.
import type { ReactNode } from "react";

export function ToastProvider({ children }: { children: ReactNode }) {
  return <>{children}</>;
}

export function useToast() {
  return { toast: (_msg: string) => {} };
}
