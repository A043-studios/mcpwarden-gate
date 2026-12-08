import { useEffect, useRef, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import { Check, ChevronDown, Menu, Monitor, Moon, Sun, Users } from "lucide-react";
import { de } from "@/i18n/de";
import { formatDateInput } from "@/lib/format";
import type { ThemePref } from "@/lib/prefs";
import type { RangeChoice, RangePreset } from "@/lib/range";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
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

// ── Profile picker ────────────────────────────────────────────────────────────

function ProfilePicker({ value, options, onChange }: {
  value: string;
  options: string[];
  onChange(v: string): void;
}) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const handler = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", handler);
    return () => document.removeEventListener("mousedown", handler);
  }, [open]);

  const label = value || de.header.allProfiles;

  return (
    <div ref={ref} className="relative">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-label={de.header.profile}
        className={cn(
          "label-caps inline-flex h-8 items-center gap-2 rounded-md border border-input bg-background px-3 text-[13px] text-foreground transition-all duration-150 hover:bg-accent hover:text-accent-foreground active:scale-[0.97]",
          open && "border-ring bg-accent text-accent-foreground",
        )}
      >
        <Users aria-hidden className="size-3.5 shrink-0 text-muted-foreground" />
        <span className="max-w-[9rem] truncate">{label}</span>
        <ChevronDown
          aria-hidden
          className={cn(
            "size-3.5 shrink-0 text-muted-foreground transition-transform duration-200",
            open && "rotate-180",
          )}
        />
      </button>

      <AnimatePresence>
        {open && (
          <motion.div
            role="listbox"
            aria-label={de.header.profile}
            initial={{ opacity: 0, y: -6, scale: 0.97 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: -6, scale: 0.97 }}
            transition={{ duration: 0.14, ease: "easeOut" }}
            className="absolute right-0 top-full z-50 mt-1.5 min-w-52 rounded-xl border bg-card/95 p-1 shadow-xl backdrop-blur-sm"
          >
            {/* "Alle Profile" */}
            <button
              type="button"
              role="option"
              aria-selected={value === ""}
              onClick={() => { onChange(""); setOpen(false); }}
              className={cn(
                "flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-sm transition-colors hover:bg-accent hover:text-accent-foreground",
                value === "" && "text-foreground font-medium",
              )}
            >
              <span className="flex size-4 shrink-0 items-center justify-center">
                {value === "" && <Check aria-hidden className="size-3.5" />}
              </span>
              <span className="flex-1 truncate text-left">{de.header.allProfiles}</span>
            </button>

            {options.length > 0 && (
              <div className="my-1 h-px bg-border" />
            )}

            {options.map((name) => (
              <button
                key={name}
                type="button"
                role="option"
                aria-selected={value === name}
                onClick={() => { onChange(name); setOpen(false); }}
                className={cn(
                  "flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-sm transition-colors hover:bg-accent hover:text-accent-foreground",
                  value === name && "text-foreground font-medium",
                )}
              >
                <span className="flex size-4 shrink-0 items-center justify-center">
                  {value === name && <Check aria-hidden className="size-3.5" />}
                </span>
                <span className="flex-1 truncate text-left">{name}</span>
              </button>
            ))}
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}

// ── Page header ───────────────────────────────────────────────────────────────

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
            <ProfilePicker value={p.profile} options={p.profiles} onChange={p.onProfile} />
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
