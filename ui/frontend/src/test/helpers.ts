// Small helpers for the component tests: react-test-renderer (no DOM) and stand-ins for the dashboard object.
import type { ReactTestInstance } from "react-test-renderer";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

export function textOf(node: ReactTestInstance | string): string {
  if (typeof node === "string") return node;
  return node.children.map((c) => textOf(c as ReactTestInstance | string)).join("");
}

export function buttons(root: ReactTestInstance, label: string | RegExp): ReactTestInstance[] {
  return root.findAll((n) => n.type === "button" && (typeof label === "string" ? textOf(n) === label : label.test(textOf(n))));
}
