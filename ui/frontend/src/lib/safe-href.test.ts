import { describe, expect, it } from "vitest";
import { parseCredential } from "./credential";
import { anchorHref, parseRoute, routeHref, sessionHref } from "./safe-href";

describe("link targets from data", () => {
  it("accepts only checked session ids", () => {
    expect(sessionHref("0123456789abcdef")).toBe("#/session/0123456789abcdef");
    expect(sessionHref("n1")).toBe("#/session/n1");
    for (const bad of ["javascript:alert(1)", "../x", "0123456789ABCDEF", "0123456789abcde", "<b>", "", null, undefined, 5, "__proto__"]) {
      expect(sessionHref(bad)).toBeUndefined();
    }
  });
  it("accepts only the anchor shapes of the model", () => {
    expect(anchorHref("s-0123456789abcdef-12")).toBe("#s-0123456789abcdef-12");
    expect(anchorHref("s-0123456789abcdef-i3")).toBe("#s-0123456789abcdef-i3");
    expect(anchorHref("s-0123456789abcdef-1-2")).toBe("#s-0123456789abcdef-1-2");
    expect(anchorHref("javascript:1")).toBeUndefined();
    expect(anchorHref("s-0123456789abcdef-1\"onmouseover")).toBeUndefined();
  });
  it("routes are fixed hashes", () => {
    expect(routeHref("overview")).toBe("#/");
    expect(routeHref("sessions")).toBe("#/sessions");
    expect(routeHref("about")).toBe("#/about");
  });
});

describe("parseRoute", () => {
  it("knows the views", () => {
    expect(parseRoute("")).toEqual({ id: "overview" });
    expect(parseRoute("#/")).toEqual({ id: "overview" });
    expect(parseRoute("#/live")).toEqual({ id: "live" });
    expect(parseRoute("#/policy")).toEqual({ id: "policy" });
    expect(parseRoute("#/about")).toEqual({ id: "about" });
    expect(parseRoute("#/session/0123456789abcdef")).toEqual({ id: "session", sid: "0123456789abcdef" });
    expect(parseRoute("#s-0123456789abcdef-4")).toEqual({ id: "session", sid: "0123456789abcdef", anchor: "s-0123456789abcdef-4" });
  });
  it("keeps the view for other fragments (skip link) and refuses bad ones", () => {
    expect(parseRoute("#main")).toBeNull();
    expect(parseRoute("#/session/../../x")).toBeNull();
    expect(parseRoute("#/constructor")).toBeNull();
    expect(parseRoute("#/__proto__")).toBeNull();
    expect(parseRoute("#/about/")).toBeNull();
    expect(parseRoute("#/About")).toBeNull();
  });
});

describe("parseCredential", () => {
  const token = "A".repeat(43);
  it("takes a token or a one-time code from the fragment", () => {
    expect(parseCredential(`#t=${token}`)).toEqual({ kind: "t", value: token });
    expect(parseCredential(`#c=${"b".repeat(24)}`)).toEqual({ kind: "c", value: "b".repeat(24) });
    expect(parseCredential(`#x=1&t=${token}`)).toEqual({ kind: "t", value: token });
  });
  it("a token wins over a code", () => {
    expect(parseCredential(`#c=${"b".repeat(24)}&t=${token}`)).toEqual({ kind: "t", value: token });
  });
  it("refuses short, long or odd values", () => {
    expect(parseCredential("#t=short")).toBeNull();
    expect(parseCredential(`#t=${"A".repeat(129)}`)).toBeNull();
    expect(parseCredential(`#t=${token}!`)).toBeNull();
    expect(parseCredential("#/sessions")).toBeNull();
    expect(parseCredential("")).toBeNull();
  });
});
