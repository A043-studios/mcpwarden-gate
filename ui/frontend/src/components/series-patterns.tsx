// Fill patterns of the series of the calls chart: each series has its own pattern as well as its own colour (colour is
// never the only carrier). Defined once (rendered by the app), used as fill="url(#ser-<key>)" in the chart and the legend.
export type SeriesKey = "allowed" | "blocked" | "asked" | "other";
export const SERIES_KEYS: SeriesKey[] = ["allowed", "blocked", "asked", "other"];

export function SeriesPatternDefs() {
  return (
    <svg aria-hidden focusable="false" width="0" height="0" className="absolute">
      <defs>
        <pattern id="ser-allowed" patternUnits="userSpaceOnUse" width="6" height="6"><rect width="6" height="6" className="ser-bg-allowed" /></pattern>
        <pattern id="ser-blocked" patternUnits="userSpaceOnUse" width="6" height="6">
          <rect width="6" height="6" className="ser-bg-blocked" />
          <path d="M-1,1 l2,-2 M0,6 l6,-6 M5,7 l2,-2" className="ser-fg" strokeWidth="1.5" />
        </pattern>
        <pattern id="ser-asked" patternUnits="userSpaceOnUse" width="6" height="6">
          <rect width="6" height="6" className="ser-bg-asked" />
          <circle cx="3" cy="3" r="1.1" className="ser-fgf" />
        </pattern>
        <pattern id="ser-other" patternUnits="userSpaceOnUse" width="6" height="6">
          <rect width="6" height="6" className="ser-bg-other" />
          <path d="M0,3 h6" className="ser-fg" strokeWidth="1" />
        </pattern>
      </defs>
    </svg>
  );
}

export function SeriesSwatch({ k }: { k: SeriesKey }) {
  return (
    <svg aria-hidden width="18" height="12" viewBox="0 0 18 12" className="shrink-0">
      <rect x="0.5" y="0.5" width="17" height="11" rx="2" fill={`url(#ser-${k})`} stroke="var(--foreground)" strokeOpacity="0.6" />
    </svg>
  );
}
