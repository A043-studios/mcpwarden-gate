// The title of the browser tab for each view (WCAG 2.4.2): the page name and the product; a session by its short id.
import { de } from "@/i18n/de";
import { shortSid } from "@/lib/format";
import type { Route } from "@/lib/safe-href";

export function pageTitle(route: Route): string {
  let name: string;
  if (route.id === "session") name = `${de.pages.session} ${shortSid(route.sid)}`;
  else if (route.id === "server") name = `${de.pages.server} ${route.name}`;
  else name = de.pages[route.id];
  return `${name} · ${de.app.name}`;
}
