// The D5 rules (docs/SPEC-ui2.md) must really fire: lint snippets of forbidden code with the project's config.
// And a plain text scan of our own source (not the bundle, which contains library code) for the forbidden words.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { ESLint } from "eslint";
import { describe, expect, it } from "vitest";

const ROOT = join(fileURLToPath(new URL("..", import.meta.url)));
const eslint = new ESLint({ cwd: ROOT, overrideConfigFile: join(ROOT, "eslint.config.js") });

async function problems(code: string, file = "src/components/x.tsx"): Promise<string[]> {
  const [res] = await eslint.lintText(code, { filePath: join(ROOT, file) });
  return (res?.messages ?? []).map((m) => `${m.ruleId}: ${m.message}`);
}

const BAD: [string, string][] = [
  ["dangerouslySetInnerHTML", "export const A = ({ t }: { t: string }) => <div dangerouslySetInnerHTML={{ __html: t }} />;"],
  ["innerHTML", "export function f(el: HTMLElement, t: string) { el.innerHTML = t; }"],
  ["outerHTML", "export function f(el: HTMLElement, t: string) { el.outerHTML = t; }"],
  ["insertAdjacentHTML", "export function f(el: HTMLElement, t: string) { el.insertAdjacentHTML('beforeend', t); }"],
  ["document.write", "export function f(t: string) { document.write(t); }"],
  ["eval", "export function f(t: string) { return eval(t); }"],
  ["new Function", "export function f(t: string) { return new Function(t); }"],
  ["string timer", "export function f() { setTimeout('alert(1)', 1); }"],
  ["dynamic href", "export const A = ({ u }: { u: string }) => <a href={u}>x</a>;"],
  ["template href", "export const A = ({ u }: { u: string }) => <a href={`#/x/${u}`}>x</a>;"],
  ["dynamic src", "export const A = ({ u }: { u: string }) => <img src={u} alt='' />;"],
  ["javascript url", "export const u = 'javascript:alert(1)';"],
  ["localStorage outside prefs", "export const t = () => localStorage.getItem('token');"],
  ["window.localStorage", "export const t = () => window.localStorage.getItem('token');"],
  ["sessionStorage", "export const t = () => sessionStorage.getItem('token');"],
  ["cookie", "export const t = () => document.cookie;"],
  ["attribute spread", "export const A = (p: Record<string, string>) => <a {...p}>x</a>;"],
  ["title built from several parts", "export const A = ({ a }: { a: string }) => <span title={`x ${a}`}>x</span>;"],
  ["title concatenated", "export const A = ({ a }: { a: string }) => <span title={'x' + a}>x</span>;"],
  ["DOMParser", "export const t = (s: string) => new DOMParser().parseFromString(s, 'text/html');"],
  // review V6: ways around the plain patterns
  ["computed innerHTML", "export function f(el: HTMLElement, t: string) { el['inner' + 'HTML'] = t; }"],
  ["Reflect.set innerHTML", "export function f(el: HTMLElement, t: string) { Reflect.set(el, 'innerHTML', t); }"],
  ["a.href = x", "export function f(a: HTMLAnchorElement, t: string) { a.href = t; }"],
  ["setAttribute href", "export function f(a: HTMLElement, t: string) { a.setAttribute('href', t); }"],
  ["setAttribute onclick", "export function f(a: HTMLElement, t: string) { a.setAttribute('onclick', t); }"],
  ["location.href = x", "export function f(t: string) { window.location.href = t; }"],
  ["location.assign", "export function f(t: string) { location.assign(t); }"],
  ["window.location.replace", "export function f(t: string) { window.location.replace(t); }"],
  ["createElement script", "export function f(t: string) { const s = document.createElement('script'); s.src = t; document.body.append(s); }"],
  ["globalThis Function", "export function f(t: string) { return globalThis['Func' + 'tion'](t)(); }"],
  ["target blank without rel", "export const A = () => <a href='#/live' target='_blank'>x</a>;"],
  ["target blank with rel noopener only", "export const A = () => <a href='#/live' target='_blank' rel='noopener'>x</a>;"],
  ["img src of another origin", "export const A = () => <img src='https://evil.example/x.png' alt='' />;"],
  ["href literal of another origin", "export const A = () => <a href='https://evil.example/'>x</a>;"],
  ["protocol-relative href", "export const A = () => <a href='//evil.example/'>x</a>;"],
  ["style with data", "export const A = ({ t }: { t: string }) => <div style={{ background: t }} />;"],
  ["window['op'+'en']", "export function f(t: string) { window['op' + 'en'](t); }"],
  ["window['open']", "export function f(t: string) { window['open'](t); }"],
  ["import(variable)", "export async function f(t: string) { return await import(/* @vite-ignore */ t); }"],
  ["postMessage", "export function f() { window.postMessage('x', '*'); }"],
  ["message listener", "export function f() { window.addEventListener('message', () => undefined); }"],
];
const GOOD: [string, string][] = [
  ["checked helper", "import { sessionHref } from '@/lib/safe-href'; export const A = ({ s }: { s: string }) => <a href={sessionHref(s)}>x</a>;"],
  ["literal href", "export const A = () => <a href='#/live'>x</a>;"],
  ["title with a string of the API as it is", "export const A = ({ a }: { a: string }) => <span title={a}>x</span>;"],
  ["text node", "export const A = ({ t }: { t: string }) => <span>{t}</span>;"],
  ["external link with both rel values", "export const A = () => <a href={A043_URL} target='_blank' rel='noopener noreferrer'>x</a>;"],
  ["custom property in style", "export const A = ({ c }: { c: string }) => <i style={{ '--swatch': c } as React.CSSProperties} />;"],
  ["fixed import()", "export async function f() { return await import('./mock'); }"],
  ["reading the hash", "export const h = () => window.location.hash;"],
];

describe("ESLint rules of D5", () => {
  it.each(BAD)("rejects %s", async (_n, code) => {
    expect((await problems(code)).length).toBeGreaterThan(0);
  });
  it.each(GOOD)("accepts %s", async (_n, code) => {
    expect(await problems(code)).toEqual([]);
  });
  it("only src/lib/prefs.ts may use localStorage", async () => {
    expect(await problems("export const t = () => window.localStorage.getItem('x');", "src/lib/prefs.ts")).toEqual([]);
  });
});

function walk(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(dir, e.name)) : [join(dir, e.name)]));
}

describe("the inbox page sends only from a click", () => {
  const text = readFileSync(join(ROOT, "src/pages/inbox.tsx"), "utf8");
  const code = text.replace(/\/\/[^\n]*/g, "");
  it("calls send/onSend only inside an onClick handler", () => {
    const calls = [...code.matchAll(/\b(?:send|onSend)\(req, "(?:grant|deny)"\)/g)];
    expect(calls.length).toBeGreaterThanOrEqual(3);
    for (const m of calls) {
      const before = code.slice(Math.max(0, (m.index ?? 0) - 24), m.index);
      expect(before, m[0]).toMatch(/onClick=\{\(\) => $/);
    }
  });
  it("decides through the transport in one place only, and no effect or timer decides", () => {
    expect(code.match(/\.decide\(/g)?.length).toBe(1);
    for (const m of code.matchAll(/use(?:Effect|LayoutEffect)\(\(\) => \{[\s\S]*?\}, \[/g)) expect(m[0]).not.toMatch(/decide|send\(|onSend\(/);
    expect(code).not.toMatch(/keydown|keyup|keypress|onKeyDown|onKeyUp|accessKey/); // no shortcut for grant
  });
  it("uses the native dialog, focuses Ablehnen first, and sends nothing on its own", () => {
    expect(code).toMatch(/showModal\(\)/);
    expect(code.indexOf("deny.current ?? back.current")).toBeGreaterThan(code.indexOf("showModal()"));
    expect(code).not.toMatch(/react-remove-scroll|@radix-ui\/react-dialog/);
  });
});

describe("own source, text scan", () => {
  const files = walk(join(ROOT, "src")).filter((f) => /\.(ts|tsx)$/.test(f) && !/\.test\.tsx?$/.test(f));
  const FORBIDDEN = [/dangerouslySetInnerHTML/, /\binnerHTML\b/, /\bouterHTML\b/, /insertAdjacentHTML/, /document\.write/, /\beval\s*\(/, /new Function/, /document\.cookie/, /sessionStorage/, /indexedDB/];
  it.each(files.map((f) => [f.slice(ROOT.length)]))("%s has no forbidden construct", (rel) => {
    const text = readFileSync(join(ROOT, rel as string), "utf8").replace(/\/\/[^\n]*|\/\*[\s\S]*?\*\//g, "");
    for (const re of FORBIDDEN) expect(text, String(re)).not.toMatch(re);
  });
  it("the token is never stored", () => {
    const all = files.map((f) => readFileSync(f, "utf8")).join("\n");
    expect(all).not.toMatch(/localStorage\.setItem\([^)]*token/i);
    const users = files.filter((f) => /localStorage/.test(readFileSync(f, "utf8"))).map((f) => f.slice(ROOT.length));
    expect(users).toEqual(["src/lib/prefs.ts"]);
  });
});
