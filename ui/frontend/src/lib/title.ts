// The title of the browser tab for each view (WCAG 2.4.2): the page name and the product; a session by its short id.
import { de } from "@/i18n/de";
import { shortSid } from "@/lib/format";
import type { Route } from "@/lib/safe-href";

export function pageTitle(route: Route): string {
  const name = route.id === "session" ? `${de.pages.session} ${shortSid(route.sid)}` : de.pages[route.id]; // sid: checked hex
  return `${name} · ${de.app.name}`;
}
