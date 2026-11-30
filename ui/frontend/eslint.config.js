// Rules of docs/SPEC-ui2.md D5: the log is hostile input, so nothing in our own source may turn a string into
// markup, code or a URL. Bundled library code is not linted (it is checked in the browser under the CSP).
import js from "@eslint/js";
import reactHooks from "eslint-plugin-react-hooks";
import globals from "globals";
import tseslint from "typescript-eslint";

const SAFE_URL_HELPERS = "^(sessionHref|anchorHref|safeHref|routeHref)$";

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
    ] },
  },
  {
    files: ["src/lib/prefs.ts"],
    rules: { "no-restricted-globals": "off", "no-restricted-properties": "off" },
  },
  {
    files: ["src/**/*.test.ts"],
    languageOptions: { globals: { ...globals.node } },
    rules: { "no-restricted-syntax": "off", "no-restricted-globals": "off", "no-restricted-properties": "off", "no-script-url": "off" },
  },
  {
    files: ["scripts/**/*.mjs", "*.config.{js,ts}", "public/*.js"],
    languageOptions: { ecmaVersion: 2022, globals: { ...globals.node, ...globals.browser } },
  },
);
