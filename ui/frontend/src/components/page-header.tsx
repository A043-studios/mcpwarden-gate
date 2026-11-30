import { Menu, Monitor, Moon, Sun } from "lucide-react";
import { de } from "@/i18n/de";
import { formatDateInput } from "@/lib/format";
import type { ThemePref } from "@/lib/prefs";
import type { RangeChoice, RangePreset } from "@/lib/range";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";

interface Props {
  title: string;
  showFilters: boolean;
  range: RangeChoice;
  onRange(r: RangeChoice): void;
  rangeInvalid: boolean;
  rangeClamped: boolean;
  profile: string;
  profiles: string[];
  onProfile(p: string): void;
  theme: ThemePref;
  onTheme(t: ThemePref): void;
  onMenu(): void;
  menuOpen: boolean;
}

const PRESETS: RangePreset[] = ["1h", "24h", "7d", "30d", "all"];

export function PageHeader(p: Props) {
  const current = p.range.kind === "preset" ? p.range.preset : "custom";

  const onRangeValue = (v: string) => {
    if (v === "") return; // clicking the selected item again must not leave "no range"
    if (v === "custom") {
      const now = Math.floor(Date.now() / 1000);
      p.onRange({ kind: "custom", fromDay: formatDateInput(now - 6 * 86400), toDay: formatDateInput(now) });
    } else if ((PRESETS as string[]).includes(v)) {
      p.onRange({ kind: "preset", preset: v as RangePreset });
    }
  };

  return (
    <header className="sticky top-0 z-20 border-b bg-background/95 backdrop-blur supports-[backdrop-filter]:bg-background/80">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3 lg:px-8">
        <Button variant="outline" size="icon" className="lg:hidden" onClick={p.onMenu} aria-label={de.nav.open} aria-expanded={p.menuOpen} aria-controls="sidebar">
          <Menu aria-hidden />
        </Button>
        <h1 className="mr-auto text-2xl font-bold tracking-tight">{p.title}</h1>

        {p.showFilters ? (
          <>
            <ToggleGroup type="single" value={current} onValueChange={onRangeValue} aria-label={de.header.rangeLabel}>
              {PRESETS.map((k) => <ToggleGroupItem key={k} value={k}>{de.header.ranges[k]}</ToggleGroupItem>)}
              <ToggleGroupItem value="custom">{de.header.ranges.custom}</ToggleGroupItem>
            </ToggleGroup>
            <label className="flex items-center gap-2 text-xs text-muted-foreground">
              <span className="label-caps text-[13px]">{de.header.profile}</span>
              <Select value={p.profile} onChange={(e) => p.onProfile(e.target.value)} className="max-w-48 text-foreground">
                <option value="">{de.header.allProfiles}</option>
                {p.profiles.map((name) => <option key={name} value={name}>{name}</option>)}
              </Select>
            </label>
          </>
        ) : null}

        <ToggleGroup type="single" value={p.theme} onValueChange={(v) => { if (v === "light" || v === "dark" || v === "system") p.onTheme(v); }} aria-label={de.header.theme}>
          <ToggleGroupItem value="light" aria-label={de.header.themeLight}><Sun aria-hidden /></ToggleGroupItem>
          <ToggleGroupItem value="dark" aria-label={de.header.themeDark}><Moon aria-hidden /></ToggleGroupItem>
          <ToggleGroupItem value="system" aria-label={de.header.themeSystem}><Monitor aria-hidden /></ToggleGroupItem>
        </ToggleGroup>
      </div>

      {p.showFilters && p.range.kind === "custom" ? (
        <div className="flex flex-wrap items-end gap-3 px-4 pb-3 lg:px-8">
          <label className="flex flex-col gap-1 text-xs text-muted-foreground">
            {de.header.from}
            <Input type="date" value={p.range.fromDay} onChange={(e) => p.range.kind === "custom" && p.onRange({ ...p.range, fromDay: e.target.value })} className="w-40 text-foreground" />
          </label>
          <label className="flex flex-col gap-1 text-xs text-muted-foreground">
            {de.header.to}
            <Input type="date" value={p.range.toDay} onChange={(e) => p.range.kind === "custom" && p.onRange({ ...p.range, toDay: e.target.value })} className="w-40 text-foreground" />
          </label>
          {p.rangeInvalid ? <p role="alert" className="text-xs text-bad">{de.header.customInvalid}</p> : null}
        </div>
      ) : null}
      {p.showFilters && p.rangeClamped ? <p className="px-4 pb-2 text-xs text-warn lg:px-8">{de.header.clamped}</p> : null}
    </header>
  );
}
