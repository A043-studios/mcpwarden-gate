import * as React from "react";
import { cn } from "@/lib/utils";

// Pulse only without "reduce motion" (also disabled globally in index.css).
function Skeleton({ className, ...props }: React.ComponentProps<"div">) {
  return <div data-slot="skeleton" aria-hidden="true" className={cn("skeleton-shimmer rounded-md", className)} {...props} />;
}

export { Skeleton };
