import { useEffect, useState } from "react";
import { parseRoute, type Route } from "@/lib/safe-href";

/** The route of the address fragment ("#/sessions", "#/session/<sid>"). Another fragment (a skip link) keeps the view. */
export function useRoute(): Route {
  const [route, setRoute] = useState<Route>(() => parseRoute(window.location.hash) ?? { id: "overview" });
  useEffect(() => {
    const on = () => {
      const r = parseRoute(window.location.hash);
      if (r) setRoute(r);
    };
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return route;
}
