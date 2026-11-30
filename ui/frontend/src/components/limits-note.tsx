import { de } from "@/i18n/de";

/** "Was dieses Dashboard nicht belegt": compact, but visible on every page (D6). With --inbox it says that the page writes. */
export function LimitsNote({ inbox }: { inbox: boolean }) {
  return (
    <details className="rounded-xl border bg-card px-4 py-3 text-sm text-muted-foreground">
      <summary className="cursor-pointer rounded-sm font-medium text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring">{de.limits.title}</summary>
      <ul className="mt-2 list-disc space-y-1 pl-5">
        {de.limits.items.map((t) => <li key={t}>{t}</li>)}
        <li>{inbox ? de.limits.writesInbox : de.limits.readOnly}</li>
      </ul>
    </details>
  );
}
