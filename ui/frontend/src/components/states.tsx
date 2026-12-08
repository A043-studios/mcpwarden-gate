import { AlertCircle, Info } from "lucide-react";
import { motion } from "motion/react";
import { de } from "@/i18n/de";
import { BAD } from "@/lib/api";
import type { Failure } from "@/hooks/use-dashboard";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";

export function failureText(f: Failure): string {
  if (f.status === BAD) return de.states.errorBad;
  if (f.status === 0) return de.states.errorNet;
  if (f.status > 0) return de.states.errorHttp(f.status);
  return de.states.errorBad;
}

export function ErrorNotice({ failure, onRetry, missing }: { failure: Failure; onRetry?(): void; missing?: boolean }) {
  return (
    <motion.div
      role="alert"
      initial={{ opacity: 0, scale: 0.98 }}
      animate={{ opacity: 1, scale: 1 }}
      transition={{ duration: 0.2, ease: "easeOut" }}
      className="flex flex-wrap items-center gap-3 rounded-xl border border-bad/40 bg-bad-bg px-4 py-3 text-sm text-bad"
    >
      <AlertCircle aria-hidden className="size-5 shrink-0" />
      <div className="min-w-0 flex-1">
        <p className="font-semibold">{de.states.errorTitle}</p>
        <p>{missing ? de.states.statsMissing : failureText(failure)}</p>
      </div>
      {onRetry ? <Button variant="outline" size="sm" onClick={onRetry}>{de.states.retry}</Button> : null}
    </motion.div>
  );
}

export function InfoNotice({ children, className }: { children: React.ReactNode; className?: string }) {
  return (
    <motion.p
      role="status"
      initial={{ opacity: 0, y: 4 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2, ease: "easeOut" }}
      className={cn("flex items-start gap-2 rounded-xl border bg-muted px-4 py-3 text-sm text-muted-foreground", className)}
    >
      <Info aria-hidden className="mt-0.5 size-4 shrink-0" />
      <span>{children}</span>
    </motion.p>
  );
}

export function EmptyState({ children }: { children: React.ReactNode }) {
  return <p className="grid min-h-24 place-items-center rounded-lg border border-dashed px-4 py-6 text-center text-sm text-muted-foreground">{children}</p>;
}

/** Placeholder card while data loads. aria-busy marks the region; the text is for screen readers only. */
export function CardSkeleton({ className, lines = 3 }: { className?: string; lines?: number }) {
  return (
    <div aria-busy="true" className={cn("flex flex-col gap-3 rounded-xl border bg-card p-5", className)}>
      <span className="sr-only">{de.states.loading}</span>
      <Skeleton className="h-4 w-1/3" />
      {Array.from({ length: lines }, (_, i) => <Skeleton key={i} className="h-6 w-full" />)}
    </div>
  );
}
