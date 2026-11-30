import { describe, expect, it } from "vitest";
import TestRenderer from "react-test-renderer";
import { ToolName, toolParts } from "@/components/bits";
import { textOf } from "@/test/helpers";

describe("ToolName", () => {
  it("offers a break after . and _ and keeps every part as text", () => {
    expect(toolParts("fs.read_text_file")).toEqual(["fs.", "read_", "text_", "file"]);
    expect(toolParts("plain")).toEqual(["plain"]);
    expect(toolParts("")).toEqual([""]);
  });
  it("renders the name unchanged as text, with <wbr> between the parts and no HTML from the data", () => {
    const evil = "<img src=x onerror=alert(1)>.a_b";
    let r!: TestRenderer.ReactTestRenderer;
    TestRenderer.act(() => { r = TestRenderer.create(<ToolName name={evil} />); });
    const root = r.root;
    expect(textOf(root)).toBe(evil);
    expect(root.findAll((n) => n.type === "wbr").length).toBe(toolParts(evil).length - 1);
    expect(root.findAll((n) => n.type === "img").length).toBe(0);
  });
});
