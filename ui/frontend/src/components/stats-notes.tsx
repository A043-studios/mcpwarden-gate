import { statsNotes } from "@/lib/stats-notes";
import type { Stats } from "@/lib/types";
import { Note } from "@/components/bits";

/** Under the figures: what they do not include (rows without a valid time) and every cut of the lists. Text only. */
export function StatsNotes({ stats }: { stats: Stats | null }) {
  const notes = statsNotes(stats);
  if (notes.length === 0) return null;
  return (
    <div role="note" className="flex flex-col gap-2">
      {notes.map((t, i) => <Note key={i}>{t}</Note>)}
    </div>
  );
}
