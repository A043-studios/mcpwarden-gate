// The view "Freigaben (offen)" (only with --inbox): the open requests of the approvals inbox and the one thing this
// dashboard writes, a person's decision on one request.
//
// Rules this file keeps (docs/SPEC-inbox.md, 5):
// * nothing is sent without a click: postDecision() is called only from the click handlers of the buttons below;
//   no timer, no stream hint, no load and no key press sends anything, and there is no shortcut for "grant";
// * "deny" is one click; "grant" is two steps: a dialog with the readable form and the time left, whose focus
//   starts on "Ablehnen";
// * every text goes in as text (h() creates text nodes only); no raw value becomes an attribute.

import { h, clear, labelChips, keepFocus } from "./dom.js";
import { postDecision, NetError } from "./net.js";

const ID = /^[0-9a-f]{32}$/;

function str(v, max = 6000) { return typeof v === "string" ? v.slice(0, max) : ""; }
function strs(v, max = 100) { return Array.isArray(v) ? v.slice(0, max).map((x) => str(x, 300)) : []; }
function isNum(v) { return typeof v === "number" && Number.isFinite(v); }

// null when the answer is not what the page reads
export function cleanInbox(body) {
  if (!body || typeof body !== "object" || !Array.isArray(body.requests) || body.requests.length > 100) return null;
  const requests = [];
  for (const r of body.requests) {
    if (!r || typeof r !== "object" || typeof r.id !== "string" || !ID.test(r.id) || !isNum(r.remaining_s)) return null;
    const form = r.form && typeof r.form === "object" ? r.form : {};
    const facts = form.facts && typeof form.facts === "object" ? form.facts : {};
    const preview = [];
    if (r.preview && typeof r.preview === "object") {
      for (const k of Object.keys(r.preview).slice(0, 20)) preview.push([str(k, 200), str(r.preview[k], 500)]);
    }
    const dests = Array.isArray(facts.destinations) ? facts.destinations.slice(0, 50).map((d) => {
      const x = d && typeof d === "object" ? d : {};
      return { raw: str(x.raw, 300), effective: str(x.effective, 300), host: str(x.host, 300), kind: str(x.kind, 20), flags: strs(x.flags, 10) };
    }) : [];
    requests.push({
      id: r.id, tool: str(r.tool, 300), control: str(r.control, 80), reason: str(r.reason, 600),
      labels: strs(r.labels_before, 10), names: strs(r.args_names), message: str(form.message),
      foreign: strs(facts.foreign, 50), hidden: strs(facts.obfuscated, 50), dests, preview,
      destTotal: Number.isInteger(facts.dest_total) && facts.dest_total >= 0 ? facts.dest_total : dests.length,
      more: Number.isInteger(r.preview_more) ? r.preview_more : 0, remaining: r.remaining_s,
      at: performance.now(),               // when this request's remaining_s was true: the time left counts from here
    });
  }
  return { requests, invalid: Number.isInteger(body.invalid) ? body.invalid : 0 };
}

const FAILS = {
  410: "Die Anfrage ist abgelaufen. Das Gateway hat den Aufruf abgelehnt.",
  404: "Die Anfrage ist nicht (mehr) offen.",
  409: "Über diese Anfrage wurde schon entschieden.",
  429: "Zu viele Entscheidungen in kurzer Zeit. Einen Moment warten und erneut versuchen.",
  403: "Die Entscheidung wurde abgewiesen (CSRF-Wert oder Herkunft). Es wurde nichts entschieden; erneut versuchen oder die Seite neu laden.",
  401: "Kein gültiger Token: die URL aus dem Terminal erneut öffnen.",
  400: "Die Entscheidung war fehlerhaft; es wurde nichts entschieden.",
  415: "Die Entscheidung war fehlerhaft; es wurde nichts entschieden.",
  503: "Der Posteingang ist nicht verfügbar (Schlüssel oder Verzeichnis).",
  0: "Keine Verbindung zum Dashboard (getrennt). Es wurde nichts entschieden.",
};

function failText(e) {
  const code = e instanceof NetError ? e.status : -1;
  return FAILS[code] || `Die Entscheidung konnte nicht gesendet werden (Code ${code}). Es wurde nichts entschieden.`;
}

function leftText(sec) {
  if (sec <= 0) return "abgelaufen";
  const n = Math.floor(sec);
  return `noch ${Math.floor(n / 60)}:${String(n % 60).padStart(2, "0")} min`;
}

export function viewInbox(st, act) {
  const el = h("div", null);
  const holder = h("div", null);
  const status = h("p", { class: "notice", role: "status", "aria-live": "polite", hidden: true });
  const dialog = h("dialog", { class: "decide", "aria-labelledby": "dlg-title" });
  el.append(h("h2", { id: "h-inbox", tabindex: -1 }, "Freigaben (offen)"),
    h("p", { class: "muted" }, "Aufrufe, die das Gateway (approval = inbox) nicht ohne einen Menschen durchlässt. Die Anzeige beschreibt, was der Aufruf bewirkt, nicht die Darstellung des Modells. Eine Entscheidung gilt für genau diesen Aufruf und einmal. Nichts wird automatisch gesendet."),
    status, holder, dialog);
  let lastSig = null;
  let open = null;                    // id of the request the dialog shows
  let busy = false;
  const clocks = [];                  // [element, request, grant button or null]: time left, redrawn every second
  let dlgClock = null;                // the same for the dialog (the list is rebuilt, the dialog is not)
  let timer = null;

  function left(req) {
    return req.remaining - (performance.now() - req.at) / 1000;      // from the fetch that brought this very request
  }

  function say(text, bad) {
    status.textContent = text;
    status.className = bad ? "notice" : "muted notice";
    if (text) status.removeAttribute("hidden"); else status.setAttribute("hidden", "");
  }

  async function send(req, decision) {
    if (busy) return;
    busy = true;
    refresh(true);
    try {
      await postDecision(req.id, decision);
      say(decision === "grant" ? `Freigabe für ${req.tool} gesendet. Das Gateway führt den Aufruf jetzt aus.` : `Ablehnung für ${req.tool} gesendet.`, false);
      closeDialog();
    } catch (e) {
      say(failText(e), true);
      if (e instanceof NetError && (e.status === 404 || e.status === 409 || e.status === 410)) closeDialog();
    } finally {
      busy = false;
      act.reload();
      refresh(true);
    }
  }

  function destList(req) {
    // foreign and hidden destinations first, marked; then the others. How many there are and how many are not shown
    const foreign = new Set(req.foreign);
    const risky = (d) => foreign.has(d.host) || d.flags.length > 0;
    const rows = req.dests.slice().sort((a, b) => Number(risky(b)) - Number(risky(a)));
    if (!rows.length) return h("p", { class: "muted" }, "Keine Ziele in den Argumenten erkannt.");
    const total = Math.max(req.destTotal, rows.length);
    const rest = total - rows.length;
    return h("div", null, [
      total > 20 ? h("p", { class: "notice", role: "alert" }, `Achtung: Dieser Aufruf nennt ${total} Ziele. Fremde und getarnte stehen oben. Prüfen Sie jedes einzelne oder lehnen Sie ab.`) : null,
      h("ul", { class: "plain" }, rows.map((d) => h("li", null, [
        h("code", null, d.host || d.effective || d.raw),
        foreign.has(d.host) ? h("strong", { class: "flag" }, "  nicht auf der Allowlist") : null,
        d.flags.length ? h("strong", { class: "flag" }, `  getarnt: ${d.flags.join(", ")}`) : null,
        d.raw && d.raw !== d.host ? h("span", { class: "muted" }, `  (steht so: ${d.raw})`) : null,
      ]))),
      rest > 0 ? h("p", { class: "notice" }, `und ${rest} weitere Ziele werden hier nicht angezeigt`) : null,
    ]);
  }

  function previewTable(req) {
    if (!req.preview.length) return h("p", { class: "muted" }, "Keine Argumente.");
    return h("div", { class: "tablewrap", role: "region", tabindex: 0, "aria-label": "Vorschau der Argumente" },
      h("table", null, [h("thead", null, h("tr", null, [h("th", { scope: "col" }, "Argument"), h("th", { scope: "col" }, "Wert (gekürzt, Geheimnisse maskiert)")])),
        h("tbody", null, req.preview.map(([k, v]) => h("tr", null, [h("td", null, h("code", null, k)), h("td", { class: "cmd" }, v)])))]));
  }

  function details(req) {
    return [
      h("p", null, [h("strong", null, "Warum gefragt: "), `${req.reason} `, h("code", { class: "ctl" }, req.control)]),
      h("p", null, [h("strong", null, "Labels der Session vor dem Aufruf: "), labelChips(req.labels)]),
      h("h4", null, "Ziele (fremde zuerst)"), destList(req),
      h("h4", null, "Lesbare Form"), h("div", { class: "cmd readable" }, req.message),
      h("h4", null, "Vorschau der Argumente"), previewTable(req),
      req.more ? h("p", { class: "muted" }, `${req.more} weitere Felder nicht gezeigt.`) : null,
    ];
  }

  function closeDialog() {
    open = null;
    if (dialog.open) dialog.close();
  }

  function openDialog(req) {
    open = req.id;
    clear(dialog);
    const clock = h("strong", { role: "timer" }, leftText(left(req)));
    const grant = h("button", { type: "button", class: "btn grant", "data-key": "dlg-grant", on: { click: () => send(req, "grant") } }, "Freigeben (einmal, nur diesen Aufruf)");
    const deny = h("button", { type: "button", class: "btn deny", "data-key": "dlg-deny", on: { click: () => send(req, "deny") } }, "Ablehnen");
    const back = h("button", { type: "button", class: "btn", "data-key": "dlg-back", on: { click: closeDialog } }, "Zurück (nichts senden)");
    dialog.append(...[h("h3", { id: "dlg-title" }, `Diesen Aufruf freigeben? ${req.tool}`),
      h("p", null, ["Zeit bis zum Ablauf: ", clock, ". Nach Ablauf lehnt das Gateway den Aufruf ab."]),
      ...details(req),
      h("p", { class: "dlgbtns" }, [deny, grant, back])].filter(Boolean));       // append(null) would write the text "null"
    dlgClock = [clock, req, grant];
    if (!dialog.open) dialog.showModal();
    deny.focus();                      // the default is to deny
  }

  dialog.addEventListener("close", () => { open = null; });

  function tick() {
    if (dlgClock && dlgClock[0].isConnected) {
      const sec = left(dlgClock[1]);
      dlgClock[0].textContent = leftText(sec);
      dlgClock[2].disabled = sec <= 0 || busy;
    }
    for (let i = clocks.length - 1; i >= 0; i -= 1) {
      const [node, req] = clocks[i];
      if (!node.isConnected) { clocks.splice(i, 1); continue; }
      const sec = left(req);
      node.textContent = leftText(sec);
    }
  }

  function card(req) {
    const clock = h("strong", { role: "timer" }, leftText(left(req)));
    clocks.push([clock, req, null]);
    return h("section", { class: "reqcard", "aria-labelledby": `req-${req.id}` }, [      // the id is 32 hex digits (checked)
      h("h3", { id: `req-${req.id}` }, [h("code", null, req.tool), "  ", h("code", { class: "ctl" }, req.control), "  ", clock]),
      ...details(req),
      h("p", { class: "dlgbtns" }, [
        h("button", { type: "button", class: "btn deny", "data-key": `deny:${req.id}`, on: { click: () => send(req, "deny") } }, "Ablehnen"),
        h("button", { type: "button", class: "btn", "data-key": `grant:${req.id}`, on: { click: () => openDialog(req) } }, "Freigeben …"),
      ]),
    ]);
  }

  function refresh(force) {
    const inb = st.inbox;
    const sig = JSON.stringify([inb.requests.map((r) => r.id), inb.invalid, inb.error, inb.enabled, busy]);
    if (force !== true && sig === lastSig) { tick(); return; }
    lastSig = sig;
    keepFocus(holder, () => {
      clocks.length = 0;
      clear(holder);
      if (!inb.enabled) { holder.appendChild(h("p", { class: "notice" }, "Der Posteingang ist nicht eingeschaltet (mcpwarden-ui --inbox).")); return; }
      if (inb.error) holder.appendChild(h("p", { class: "notice", role: "alert" }, inb.error === 401 ? FAILS[401] : "Die offenen Anfragen konnten nicht geladen werden (getrennt?). Die Anzeige kann veraltet sein."));
      if (inb.invalid) holder.appendChild(h("p", { class: "notice" }, `${inb.invalid} unbrauchbare Datei(en) im Posteingang werden nicht angezeigt.`));
      if (!inb.requests.length) holder.appendChild(h("p", { class: "muted" }, "Keine offenen Anfragen."));
      inb.requests.forEach((r) => holder.appendChild(card(r)));
    });
    if (open) {
      const still = inb.requests.find((r) => r.id === open);
      if (!still) {
        dlgClock = null;
        clear(dialog).append(h("h3", { id: "dlg-title" }, "Diese Anfrage ist nicht mehr offen"),
          h("p", null, "Sie ist abgelaufen, wurde entschieden oder vom Gateway zurückgezogen. Es wird nichts mehr gesendet."),
          h("p", null, h("button", { type: "button", class: "btn", "data-key": "dlg-back", on: { click: closeDialog } }, "Schließen")));
        open = null;
      }
    }
  }

  timer = setInterval(tick, 1000);
  return { el, refresh, destroy() { if (timer !== null) clearInterval(timer); closeDialog(); } };
}
