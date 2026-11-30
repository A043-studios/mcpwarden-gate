import { useCallback, useEffect, useState } from "react";
import { applyTheme, readTheme, writeTheme, type ThemePref } from "@/lib/prefs";

/** Theme preference (light, dark, system). "system" follows the operating system, also while the page is open. */
export function useTheme(): [ThemePref, (v: ThemePref) => void] {
  const [pref, setPref] = useState<ThemePref>(readTheme);
  useEffect(() => {
    applyTheme(pref);
    if (pref !== "system") return;
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const on = () => applyTheme("system");
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, [pref]);
  const set = useCallback((v: ThemePref) => {
    writeTheme(v);
    setPref(v);
  }, []);
  return [pref, set];
}
