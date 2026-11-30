// The slices of the controls ring: the eight biggest, the rest summed into one marked row. Names come from the log, so
// the collective row is set in brackets (a log can name a control "weitere") and every row has a key of its own.
import { de } from "@/i18n/de";

export const MAX_SLICES = 8;

export interface DonutRow {
  key: string;
  name: string;
  count: number;
  rest: boolean;
}

export function donutRows(byControl: { control: string; count: number }[]): DonutRow[] {
  const all = byControl.filter((c) => c.count > 0).sort((a, b) => b.count - a.count);
  const rows: DonutRow[] = all.slice(0, MAX_SLICES).map((c, i) => ({ key: `c${i}`, name: c.control, count: c.count, rest: false }));
  const rest = all.slice(MAX_SLICES).reduce((n, c) => n + c.count, 0);
  if (rest > 0) rows.push({ key: "rest", name: de.controls.more, count: rest, rest: true });
  return rows;
}
