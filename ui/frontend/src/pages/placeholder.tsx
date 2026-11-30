import { Construction } from "lucide-react";
import { de } from "@/i18n/de";
import { LimitsNote } from "@/components/limits-note";

/** Other views come in phase P4; until then the first interface (static/) still has them. */
export function PlaceholderPage() {
  return (
    <div className="flex flex-col gap-4">
      <section className="flex flex-col items-start gap-2 rounded-xl border bg-card p-6">
        <Construction aria-hidden className="size-5 text-muted-foreground" />
        <h2 className="text-sm font-medium">{de.pages.placeholderTitle}</h2>
        <p className="max-w-prose text-sm text-muted-foreground">{de.pages.placeholderBody}</p>
      </section>
      <LimitsNote />
    </div>
  );
}
