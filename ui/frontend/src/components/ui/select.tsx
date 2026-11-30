import * as React from "react";
import { ChevronDown } from "lucide-react";
import { cn } from "@/lib/utils";

// A native <select> in the look of shadcn's Select. Why not Radix Select: it pulls in react-remove-scroll, which
// injects a <style> element at run time; the CSP (style-src 'self') blocks that. A native select needs no
// script for the list, works with every keyboard and screen reader, and shows a good list on phones.
function Select({ className, children, ...props }: React.ComponentProps<"select">) {
  return (
    <span className="relative inline-flex items-center">
      <select
        data-slot="select"
        className={cn("h-9 appearance-none rounded-md border border-input bg-background py-1 pl-3 pr-8 text-sm text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring disabled:opacity-50", className)}
        {...props}
      >
        {children}
      </select>
      <ChevronDown aria-hidden className="pointer-events-none absolute right-2.5 size-4 text-muted-foreground" />
    </span>
  );
}

export { Select };
