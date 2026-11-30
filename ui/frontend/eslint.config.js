// Rules of docs/SPEC-ui2.md D5: the log is hostile input, so nothing in our own source may turn a string into
// markup, code or a URL. Bundled library code is not linted (it is checked in the browser under the CSP).
import js from "@eslint/js";
import reactHooks from "eslint-plugin-react-hooks";
import globals from "globals";
import tseslint from "typescript-eslint";

const SAFE_URL_HELPERS = "^(sessionHref|anchorHref|safeHref|routeHref)$";

// Ways around the plain patterns (review V6): a name built from parts, Reflect, writing a URL or an attribute, new
// documents and scripts, an external literal address, target=_blank without both rel values, data in style, import(x),
// messages between windows. Only src/lib/prefs.ts may set the theme attribute (see the override below).
const BYPASS = [
  { selector: "MemberExpression[computed=true] > BinaryExpression[operator='+'] > Literal[raw=/^[\\x27\\x22]/]", message: "No property name built from parts: it hides innerHTML, open, Function." },
  { selector: "MemberExpression[computed=true] > TemplateLiteral", message: "No property name built from parts: it hides innerHTML, open, Function." },
  { selector: "CallExpression[callee.object.name='Reflect']", message: "Reflect can set innerHTML or href by name: forbidden." },
  { selector: "AssignmentExpression[left.type='MemberExpression'][left.property.name=/^(href|src|srcset|srcdoc|action|formAction|data|codebase|innerText|textContent)$/]", message: "No assignment to a URL or markup property of an element or the location." },
  { selector: "AssignmentExpression[left.type='MemberExpression'][left.property.name=/^on[a-z]+$/]", message: "No event handler properties on elements." },
  { selector: "AssignmentExpression[left.type='Identifier'][left.name='location']", message: "No navigation by assignment." },
  { selector: "CallExpression[callee.property.name=/^(setAttribute|setAttributeNS|setAttributeNode|setAttributeNodeNS)$/]", message: "No setAttribute: href, src and on* could come from data." },
  { selector: "CallExpression[callee.property.name=/^(assign|replace)$/]:matches([callee.object.name='location'], [callee.object.property.name='location'])", message: "No navigation through location." },
  { selector: "CallExpression[callee.property.name=/^(createElement|createElementNS|importNode|adoptNode)$/]", message: "No elements made by hand (script, iframe, ...): React makes them." },
  { selector: "ImportExpression[source.type!='Literal']", message: "import() only with a fixed name." },
  { selector: "CallExpression[callee.property.name='postMessage']", message: "No postMessage." },
  { selector: "CallExpression[callee.property.name='addEventListener'][arguments.0.value='message']", message: "No message listener: nothing talks to this page from another window." },
  { selector: "JSXOpeningElement:has(JSXAttribute[name.name='target'][value.value='_blank']):not(:has(JSXAttribute[name.name='rel'][value.value=/noopener/]))", message: "target=_blank needs rel=\"noopener noreferrer\"." },
  { selector: "JSXOpeningElement:has(JSXAttribute[name.name='target'][value.value='_blank']):not(:has(JSXAttribute[name.name='rel'][value.value=/noreferrer/]))", message: "target=_blank needs rel=\"noopener noreferrer\"." },
  { selector: "JSXAttribute[name.name=/^(href|src|action|formAction|poster|xlinkHref)$/][value.type='Literal'][value.value=/^([a-zA-Z][a-zA-Z0-9+.-]*:|\\/\\/)/]", message: "No literal address of another origin: the constant A043_URL is the only one." },
  { selector: "JSXAttribute[name.name='style'] Property:not([key.value=/^--/]):not([key.name=/^(height|width|minHeight|minWidth|maxHeight|maxWidth)$/])", message: "style may carry only custom properties (--x) and sizes, never a value from the log." },
];

export default tseslint.config(
  { ignores: ["dist", "node_modules", "coverage"] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ["src/**/*.{ts,tsx}"],
    languageOptions: { ecmaVersion: 2022, globals: globals.browser },
    plugins: { "react-hooks": reactHooks },
    rules: {
      ...reactHooks.configs.recommended.rules,
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
      "no-script-url": "error",
      "no-restricted-globals": ["error",
        { name: "localStorage", message: "Only src/lib/prefs.ts may touch localStorage (theme, never the token)." },
        { name: "sessionStorage", message: "No sessionStorage: the token stays in memory." },
        { name: "indexedDB", message: "No indexedDB." },
        { name: "eval", message: "No eval." },
        { name: "Function", message: "No new Function." }],
      "no-restricted-properties": ["error",
        { object: "window", property: "localStorage", message: "Only src/lib/prefs.ts." },
        { object: "window", property: "sessionStorage", message: "No sessionStorage." },
        { object: "document", property: "cookie", message: "No cookies." },
        { object: "document", property: "write", message: "No document.write." },
        { object: "document", property: "writeln", message: "No document.write." },
        { object: "window", property: "open", message: "No window.open." }],
      "no-restricted-syntax": ["error",
        { selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']", message: "dangerouslySetInnerHTML is forbidden." },
        { selector: "Property[key.name='dangerouslySetInnerHTML']", message: "dangerouslySetInnerHTML is forbidden." },
        { selector: "MemberExpression[property.name=/^(innerHTML|outerHTML|srcdoc)$/]", message: "innerHTML/outerHTML/srcdoc are forbidden." },
        { selector: "MemberExpression[property.value=/^(innerHTML|outerHTML|srcdoc)$/]", message: "innerHTML/outerHTML/srcdoc are forbidden." },
        { selector: "Property[key.name=/^(innerHTML|outerHTML)$/]", message: "innerHTML/outerHTML are forbidden." },
        { selector: "CallExpression[callee.property.name='insertAdjacentHTML']", message: "insertAdjacentHTML is forbidden." },
        { selector: "CallExpression[callee.property.name='createContextualFragment']", message: "createContextualFragment is forbidden." },
        { selector: "CallExpression[callee.property.name='parseFromString']", message: "DOMParser is forbidden." },
        { selector: "NewExpression[callee.name='Function']", message: "new Function is forbidden." },
        { selector: "CallExpression[callee.name=/^(setTimeout|setInterval)$/][arguments.0.type=/^(Literal|TemplateLiteral)$/]", message: "No string timers." },
        { selector: "JSXAttribute[name.name=/^(href|src|action|formAction|srcDoc|poster|xlinkHref)$/] > JSXExpressionContainer > :not(CallExpression[callee.name=/" + SAFE_URL_HELPERS + "/], Identifier[name='A043_URL'])",
          message: "href/src may only be a literal or the result of a checked helper (sessionHref, anchorHref, safeHref, routeHref) or the constant A043_URL." },
        { selector: "JSXAttribute[name.name='title'] > JSXExpressionContainer > :matches(TemplateLiteral, BinaryExpression)",
          message: "A title attribute may carry a string of the API as it is (already made visible and cut by the server) or a fixed text, never one built from several parts." },
        { selector: "JSXSpreadAttribute", message: "No attribute spread in our own markup: it could carry href/src/on* from data." },
        ...BYPASS,
      ],
    },
  },
  {
    // ui components are shadcn sources: they forward props ({...props}) by design (data and refs from our own code only)
    files: ["src/components/ui/**/*.{ts,tsx}"],
    rules: { "no-restricted-syntax": ["error",
      { selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']", message: "dangerouslySetInnerHTML is forbidden." },
      { selector: "MemberExpression[property.name=/^(innerHTML|outerHTML|srcdoc)$/]", message: "innerHTML/outerHTML are forbidden." },
      { selector: "CallExpression[callee.property.name='insertAdjacentHTML']", message: "insertAdjacentHTML is forbidden." },
      { selector: "NewExpression[callee.name='Function']", message: "new Function is forbidden." },
      { selector: "JSXAttribute[name.name=/^(href|src|action|formAction|srcDoc)$/] > JSXExpressionContainer", message: "No dynamic href/src in components." },
      ...BYPASS,
    ] },
  },
  {
    files: ["src/lib/prefs.ts"],
    rules: { "no-restricted-globals": "off", "no-restricted-properties": "off" },
  },
  {
    // the one place that sets an attribute: the theme (a fixed name, a fixed value)
    files: ["src/lib/prefs.ts"],
    rules: { "no-restricted-syntax": ["error", ...BYPASS.filter((r) => !/setAttribute/.test(r.selector))] },
  },
  {
    files: ["src/**/*.test.{ts,tsx}"],
    languageOptions: { globals: { ...globals.node } },
    rules: { "no-restricted-syntax": "off", "no-restricted-globals": "off", "no-restricted-properties": "off", "no-script-url": "off" },
  },
  {
    files: ["scripts/**/*.mjs", "*.config.{js,ts}", "public/*.js"],
    languageOptions: { ecmaVersion: 2022, globals: { ...globals.node, ...globals.browser } },
  },
);
