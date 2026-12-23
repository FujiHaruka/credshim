"use strict";

// Every value from the audit log or the rules is untrusted text (a request's host and path come
// from whoever sent it), so it only ever reaches the page through textContent.

const REFUSED = new Set(["deny", "not_allowed", "off", "limited", "misdirected", "rejected", "error"]);
const USED = new Set(["inject", "oauth", "resign", "assume_role", "eks_token", "op_read"]);
const MAX_ENTRIES = 5000;
const MAX_ROWS = 1000;
const CHANGES = new Set(["switch", "add", "propose", "apply", "reject", "op_import", "op_remove"]);

const state = {
  overview: null,
  entries: [],
  next: null,
  selected: null,
  kind: "all",
  tab: "refusals",
};

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "class") node.className = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value === true ? "" : String(value));
  }
  for (const child of children.flat()) {
    if (child === undefined || child === null || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function clear(node, ...children) {
  node.replaceChildren(...children.flat().filter(Boolean));
}

async function api(path, options) {
  const response = await fetch(path, Object.assign({ credentials: "same-origin" }, options));
  let body = null;
  try {
    body = await response.json();
  } catch (_) {
    body = null;
  }
  if (!response.ok || !body || body.answer === "error") {
    const error = body && body.error ? body.error : `${response.status} ${response.statusText}`;
    throw new Error(error);
  }
  return body;
}

// ---- formatting ----

function fieldsOf(entry) {
  return entry && typeof entry.fields === "object" && entry.fields ? entry.fields : {};
}

function str(value) {
  if (value === undefined || value === null) return "";
  return typeof value === "string" ? value : String(value);
}

function when(timestamp) {
  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) return str(timestamp);
  const today = new Date();
  const time = date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  if (date.toDateString() === today.toDateString()) return time;
  return `${date.toLocaleDateString([], { month: "short", day: "numeric" })} ${time}`;
}

function untilText(seconds) {
  if (!seconds) return "";
  return new Date(seconds * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

function decisionClass(decision) {
  if (CHANGES.has(decision)) return "info";
  if (decision === "off" || decision === "limited") return "warn";
  if (REFUSED.has(decision)) return "bad";
  if (USED.has(decision)) return "good";
  return "";
}

function badge(text, kind) {
  return el("span", { class: `badge ${kind || ""}` }, text);
}

function requestText(fields) {
  if (str(fields.ingress) === "switch") {
    return `switch ${str(fields.rules)} turned ${str(fields.state)} by ${str(fields.by) || "?"}${fields.until ? ` until ${untilText(Number(fields.until))}` : ""}`;
  }
  if (str(fields.ingress) === "config") {
    const proposal = fields.proposal ? ` (proposal ${str(fields.proposal)})` : "";
    return `config ${str(fields.decision)} ${str(fields.rules)}${proposal} by ${str(fields.by) || "?"}`;
  }
  if (str(fields.ingress) === "sso_login") {
    return `aws sso login ${str(fields.rules)} asked for by ${str(fields.by) || "?"}`;
  }
  if (str(fields.ingress) === "op") {
    const item = str(fields.item) || str(fields.rules);
    return `1Password ${item}${fields.fields ? ` fields: ${str(fields.fields)}` : ""} by ${str(fields.by) || "?"}`;
  }
  if (str(fields.ingress) === "ssh_agent") {
    return `ssh ${str(fields.user)}@${str(fields.host_key)}`;
  }
  const port = str(fields.port);
  const scheme = str(fields.scheme) || "https";
  const defaultPort = (scheme === "https" && port === "443") || (scheme === "http" && port === "80");
  return `${str(fields.method)} ${scheme}://${str(fields.host)}${port && !defaultPort ? `:${port}` : ""}${str(fields.path)}`;
}

function awsOperation(fields) {
  const service = str(fields.service);
  const operation = str(fields.operation);
  if (!service && !operation) return "";
  return operation ? `${service}:${operation}` : service;
}

function warnLine(text) {
  const index = text.indexOf("!!");
  return index < 0 ? null : text.slice(index + 2).trim();
}

function copyButton(text) {
  return el("button", {
    class: "copy",
    type: "button",
    onclick: async (event) => {
      const button = event.currentTarget;
      try {
        await navigator.clipboard.writeText(text);
        button.textContent = "Copied";
      } catch (_) {
        button.textContent = "Select and copy";
      }
      setTimeout(() => { button.textContent = "Copy"; }, 1500);
    },
  }, "Copy");
}

function snippet(text, label) {
  return [
    el("div", { class: "snippet-row" }, el("span", { class: "muted" }, label || ""), copyButton(text)),
    el("pre", { class: "snippet" }, text),
  ];
}

// ---- the rules ----

function policyEntries() {
  const policy = state.overview && Array.isArray(state.overview.policy) ? state.overview.policy : [];
  return policy;
}

function ruleNamed(name) {
  return policyEntries().find((entry) => entry.name === name) || null;
}

function switchNamed(name) {
  const switches = state.overview ? state.overview.switches || [] : [];
  return switches.find((item) => item.name === name) || null;
}

function enableCommand(name) {
  const template = state.overview && state.overview.commands ? state.overview.commands.enable : "";
  return template ? template.replace("{switch}", name) : "";
}

function reloadCommand() {
  return state.overview && state.overview.commands ? state.overview.commands.reload : "";
}

function tomlList(values) {
  return `[${values.map((value) => JSON.stringify(value)).join(", ")}]`;
}

// What a rule would have to allow for a refused request, or why no rule can.
function suggestion(fields) {
  const ruleName = str(fields.rules).split(",")[0];
  const rule = ruleName ? ruleNamed(ruleName) : null;
  const reason = str(fields.reason);
  const decision = str(fields.decision);
  const service = str(fields.service);
  const operation = str(fields.operation);
  const region = str(fields.region);

  const widen = (key, value, current) => {
    const values = Array.isArray(current) ? current.slice() : [];
    if (!values.includes(value)) values.push(value);
    const kind = rule ? rule.kind : "aws_key";
    const text = `[[${kind}]]\nname = ${JSON.stringify(ruleName)}\n${key} = ${tomlList(values)}`;
    return el("div", { class: "fix" },
      el("p", {}, "To allow it, add ", el("code", {}, value), " to ", el("code", {}, key), " of rule ", el("code", {}, ruleName), ". Only that line changes."),
      snippet(text, "The rule's new line"),
      el("p", {}, "Check first that the service would allow it: if the role or permission set cannot call it either, adding it here does not help."),
      el("p", {}, "An admin applies it: they edit the config, check it with ", el("code", {}, "credshim config check"), ", and reload with ", el("code", {}, reloadCommand() || "service reload"), "."));
  };

  const scope = rule && rule.aws ? rule.aws : {};
  if (reason === "operation_not_allowed" && service && operation) {
    return widen("operations", `${service}:${operation}`, scope.operations);
  }
  if (reason === "service_not_allowed" && service) {
    return widen("services", service, scope.services);
  }
  if (reason === "region_not_allowed" && region) {
    return widen("regions", region, scope.regions);
  }
  if (decision === "off" || reason === "off") {
    const command = enableCommand(ruleName);
    return el("div", { class: "fix" },
      el("p", {}, "Rule ", el("code", {}, ruleName), " is off. Only an admin can turn it on, for a while, from their own terminal:"),
      command ? snippet(command, "For the admin") : null);
  }
  if (decision === "limited" || reason === "limited") {
    return el("div", { class: "fix" },
      el("p", {}, "Rule ", el("code", {}, ruleName), " reached its limits (see the Rules tab). Wait, or ask the admin to raise ", el("code", {}, "limits"), "."));
  }
  if (reason === "credential_operation" || reason === "unsigned_credential_operation") {
    return el("div", { class: "fix" },
      el("p", {}, "CredShim never forwards operations that issue credentials. No rule can allow it."));
  }
  if (reason === "eks_cluster_not_allowed") {
    return el("div", { class: "fix" },
      el("p", {}, "The cluster is not in ", el("code", {}, "eks_clusters"), " of rule ", el("code", {}, ruleName), ". An admin can add it."));
  }
  if (decision === "not_allowed" && !service) {
    return el("div", { class: "fix" },
      el("p", {}, "The method or path is not in ", el("code", {}, "allow_methods"), " or ", el("code", {}, "allow_paths"), " of rule ", el("code", {}, ruleName), ". An admin can widen them."));
  }
  if (reason === "sso_login_required") {
    return el("div", { class: "fix" }, el("p", {}, "The AWS SSO login has expired. A person logs in again as the admin (", el("code", {}, "aws sso login"), ")."));
  }
  return null;
}

// ---- refusals ----

function groupKey(fields) {
  return [
    str(fields.decision), str(fields.rules), str(fields.reason), str(fields.service), str(fields.operation),
    str(fields.service) ? str(fields.region) : str(fields.host),
  ].join("|");
}

function refusalGroups() {
  const groups = new Map();
  for (const entry of state.entries) {
    const fields = fieldsOf(entry);
    if (!REFUSED.has(str(fields.decision))) continue;
    const key = groupKey(fields);
    let group = groups.get(key);
    if (!group) {
      group = { key, entries: [] };
      groups.set(key, group);
    }
    group.entries.push(entry);
  }
  return [...groups.values()].sort((a, b) =>
    str(b.entries[b.entries.length - 1].timestamp).localeCompare(str(a.entries[a.entries.length - 1].timestamp)));
}

function matches(text, query) {
  return !query || text.toLowerCase().includes(query.toLowerCase());
}

function groupText(group) {
  return group.entries.map((entry) => {
    const fields = fieldsOf(entry);
    return [str(fields.id), str(fields.rules), requestText(fields), awsOperation(fields), str(fields.reason), str(fields.detail)].join(" ");
  }).join(" ");
}

function renderRefusals() {
  const query = document.getElementById("refusal-filter").value.trim();
  const groups = refusalGroups();
  const count = groups.reduce((total, group) => total + group.entries.length, 0);
  document.getElementById("refusal-count").textContent = count ? String(count) : "";
  const shown = groups.filter((group) => matches(groupText(group), query));
  const list = document.getElementById("refusal-groups");
  if (!shown.length) {
    clear(list, el("div", { class: "empty" }, groups.length ? "No refusal matches the filter." : "CredShim has refused nothing in the log so far."));
    return;
  }
  if (!state.selected || !shown.some((group) => group.key === state.selected)) {
    state.selected = shown[0].key;
  }
  clear(list, shown.map((group) => {
    const last = group.entries[group.entries.length - 1];
    const fields = fieldsOf(last);
    const decision = str(fields.decision);
    const title = awsOperation(fields) || `${str(fields.host)}${str(fields.path)}` || requestText(fields);
    return el("button", {
      class: "group",
      type: "button",
      "aria-current": group.key === state.selected ? "true" : "false",
      onclick: () => { state.selected = group.key; renderRefusals(); },
    },
    el("div", { class: "group-head" },
      badge(decision, decisionClass(decision)),
      el("span", { class: "group-title" }, title),
      el("span", { class: "times" }, `×${group.entries.length}`)),
    el("div", { class: "group-meta" },
      fields.rules ? el("span", {}, `rule ${str(fields.rules)}`) : null,
      fields.reason ? el("span", {}, str(fields.reason)) : null,
      fields.region ? el("span", {}, str(fields.region)) : null,
      el("span", {}, `last ${when(last.timestamp)}`)));
  }));
  const group = shown.find((item) => item.key === state.selected);
  renderRefusal(group);
}

function fieldList(fields, names) {
  const rows = [];
  for (const [label, value] of names) {
    if (value === "" || value === undefined || value === null) continue;
    rows.push(el("dt", {}, label), el("dd", {}, value));
  }
  return el("dl", { class: "fields" }, rows);
}

function renderRefusal(group) {
  const detail = document.getElementById("refusal-detail");
  if (!group) {
    clear(detail, el("p", { class: "muted" }, "Pick a refusal to see why, and what a rule would have to allow."));
    return;
  }
  const last = group.entries[group.entries.length - 1];
  const fields = fieldsOf(last);
  const why = str(fields.detail) || `${str(fields.decision)}${fields.reason ? ` (${str(fields.reason)})` : ""}`;
  const fix = suggestion(fields);
  const recent = group.entries.slice(-10).reverse();
  clear(detail,
    el("h2", {}, awsOperation(fields) || requestText(fields)),
    el("div", { class: "why" }, why),
    el("h3", {}, "What to do"),
    fix || el("p", { class: "muted" }, "See the reason above, and credshim docs troubleshooting."),
    el("h3", {}, "The last request"),
    fieldList(fields, [
      ["request", requestText(fields)],
      ["rule", str(fields.rules)],
      ["decision", str(fields.decision)],
      ["status", str(fields.status)],
      ["aws", awsOperation(fields)],
      ["region", str(fields.region)],
      ["cluster", str(fields.cluster)],
      ["reason", str(fields.reason)],
      ["via", str(fields.ingress)],
      ["time", when(last.timestamp)],
    ]),
    el("h3", {}, `Request ids (${group.entries.length} in all)`),
    el("dl", { class: "fields" }, recent.flatMap((entry) => [
      el("dt", {}, when(entry.timestamp)),
      el("dd", {}, str(fieldsOf(entry).id) || "-"),
    ])));
}

// ---- activity ----

function kindOf(decision) {
  if (CHANGES.has(decision)) return "switch";
  if (REFUSED.has(decision)) return "refused";
  if (USED.has(decision)) return "used";
  return "pass";
}

function renderActivity() {
  const query = document.getElementById("activity-filter").value.trim();
  const rows = [];
  for (let index = state.entries.length - 1; index >= 0 && rows.length < MAX_ROWS; index--) {
    const entry = state.entries[index];
    const fields = fieldsOf(entry);
    const decision = str(fields.decision);
    if (state.kind !== "all" && kindOf(decision) !== state.kind) continue;
    const request = requestText(fields);
    const aws = awsOperation(fields);
    if (!matches([request, str(fields.rules), aws, decision, str(fields.reason), str(fields.id)].join(" "), query)) continue;
    rows.push(el("tr", { onclick: () => showEntry(entry) },
      el("td", { class: "time" }, when(entry.timestamp)),
      el("td", {}, badge(decision, decisionClass(decision))),
      el("td", {}, str(fields.status)),
      el("td", { class: "req" }, request),
      el("td", {}, str(fields.rules)),
      el("td", { class: "mono" }, aws ? `${aws}${fields.reason ? ` (${str(fields.reason)})` : ""}` : "")));
  }
  const body = document.getElementById("activity-rows");
  if (!rows.length) {
    clear(body, el("tr", {}, el("td", { colspan: "6", class: "muted" }, "Nothing to show.")));
    return;
  }
  clear(body, rows);
}

function showEntry(entry) {
  const drawer = document.getElementById("activity-detail");
  const fields = fieldsOf(entry);
  const fix = REFUSED.has(str(fields.decision)) ? suggestion(fields) : null;
  clear(drawer,
    el("button", { class: "copy close", type: "button", onclick: () => drawer.classList.add("hidden") }, "Close"),
    el("h2", {}, requestText(fields)),
    fields.detail ? el("div", { class: "why" }, str(fields.detail)) : null,
    fix,
    el("h3", {}, "The entry"),
    el("pre", { class: "snippet" }, JSON.stringify(entry, null, 2)));
  drawer.classList.remove("hidden");
}

// ---- rules ----

function renderRules() {
  const query = document.getElementById("rule-filter").value.trim();
  const cards = document.getElementById("rule-cards");
  const policy = policyEntries();
  if (!policy.length) {
    clear(cards, el("div", { class: "empty" }, state.overview ? "The proxy names no rules." : "Loading."));
    return;
  }
  const counts = state.overview.counts || {};
  const shown = policy.filter((entry) => matches([entry.kind, entry.name, entry.summary, ...(entry.details || [])].join(" "), query));
  clear(cards, shown.map((entry) => {
    const sw = switchNamed(entry.name);
    const count = counts[entry.name];
    const lines = [entry.summary, ...(entry.details || [])];
    return el("div", { class: "card" },
      el("div", { class: "card-head" },
        badge(entry.kind, "info"),
        el("span", { class: "card-name" }, entry.name),
        sw ? el("span", { class: "state" }, badge(sw.state === "on" ? "on" : "off", sw.state === "on" ? "good" : "warn"),
          sw.until ? el("span", { class: "muted" }, ` until ${untilText(sw.until)}`) : null) : null),
      el("ul", { class: "details" }, lines.map((line, index) => {
        const warning = warnLine(line);
        const text = warning === null ? line : line.slice(0, line.indexOf("!!")).trim();
        return el("li", { class: [index === 0 ? "summary" : "", warning === null ? "" : "warn"].join(" ").trim() },
          text, warning === null ? null : el("div", {}, `⚠ ${warning}`));
      })),
      count ? el("div", { class: "counters" },
        ...[["used", count.injected + count.exchanged], ["denied", count.denied], ["not allowed", count.not_allowed], ["off", count.off], ["limited", count.limited], ["failed", count.failed]]
          .map(([label, value]) => el("span", {}, el("b", {}, String(value)), ` ${label}`))) : null);
  }));
}

// ---- proposals ----

function proposals() {
  return state.overview && Array.isArray(state.overview.proposals) ? state.overview.proposals : [];
}

function entryLines(entry) {
  const lines = [entry.summary, ...(entry.details || [])];
  return el("ul", { class: "details" }, lines.map((line, index) => {
    const warning = warnLine(str(line));
    const text = warning === null ? str(line) : str(line).slice(0, str(line).indexOf("!!")).trim();
    return el("li", { class: [index === 0 ? "summary" : "", warning === null ? "" : "warn"].join(" ").trim() },
      text, warning === null ? null : el("div", {}, `⚠ ${warning}`));
  }));
}

function renderProposals() {
  const list = proposals();
  document.getElementById("proposal-count").textContent = list.length ? String(list.length) : "";
  const cards = document.getElementById("proposal-cards");
  if (!list.length) {
    clear(cards, el("div", { class: "empty" }, state.overview ? "No proposal is waiting." : "Loading."));
    return;
  }
  clear(cards, list.map((proposal) => {
    const replaces = Array.isArray(proposal.replaces) ? proposal.replaces.map(str) : [];
    const entries = Array.isArray(proposal.entries) ? proposal.entries : [];
    return el("div", { class: "card" },
      el("div", { class: "card-head" },
        badge("proposal", "info"),
        el("span", { class: "card-name" }, str(proposal.id)),
        el("span", { class: "muted" }, ` from uid ${str(proposal.by)} at ${untilText(Number(proposal.at))}`)),
      proposal.note ? el("div", { class: "why" }, str(proposal.note)) : null,
      entries.map((entry) => el("div", {},
        el("div", {}, badge(str(entry.kind), replaces.includes(`${str(entry.kind)} "${str(entry.name)}"`) ? "warn" : "info"), " ", el("b", {}, str(entry.name)),
          replaces.includes(`${str(entry.kind)} "${str(entry.name)}"`) ? el("span", { class: "muted" }, " replaces the one the config has now") : null),
        entryLines(entry))),
      el("div", {}, ...snippet(str(proposal.review), "Admin, in an admin session: shows this list, asks for new secrets, applies and reloads")));
  }));
}

// ---- switches ----

let offTarget = null;

function renderSwitches() {
  const body = document.getElementById("switch-rows");
  const switches = state.overview ? state.overview.switches || [] : [];
  if (!switches.length) {
    clear(body, el("tr", {}, el("td", { colspan: "6", class: "muted" }, "No rule has a switch.")));
    return;
  }
  clear(body, switches.map((item) => {
    const on = item.state === "on";
    const command = enableCommand(item.name);
    return el("tr", {},
      el("td", {}, el("b", {}, item.name)),
      el("td", {}, badge(on ? "on" : "off", on ? "good" : "warn")),
      el("td", { class: "muted" }, item.default),
      el("td", {}, untilText(item.until)),
      el("td", {}, str(item.reason)),
      el("td", {}, on
        ? el("button", { class: "danger", type: "button", onclick: () => openOff(item) }, "Turn off")
        : command ? el("div", {}, el("span", { class: "muted" }, "Admin: "), el("code", {}, command), " ", copyButton(command)) : null));
  }));
}

function openOff(item) {
  offTarget = item;
  document.getElementById("off-name").textContent = item.name;
  document.getElementById("off-reason").value = "";
  document.getElementById("off-error").classList.add("hidden");
  document.getElementById("off-dialog").showModal();
}

async function submitOff(event) {
  const dialog = document.getElementById("off-dialog");
  if (event.submitter && event.submitter.value !== "ok") return;
  event.preventDefault();
  const forValue = document.getElementById("off-for").value;
  const reason = document.getElementById("off-reason").value.trim();
  const body = { name: offTarget.name };
  if (forValue) body.for_secs = Number(forValue);
  if (reason) body.reason = reason;
  const error = document.getElementById("off-error");
  try {
    await api("/api/off", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    dialog.close();
    await refreshOverview();
  } catch (err) {
    error.textContent = err.message;
    error.classList.remove("hidden");
  }
}

// ---- loading ----

function setLive(ok, text) {
  document.getElementById("live-dot").className = `dot ${ok ? "ok" : "bad"}`;
  document.getElementById("live-text").textContent = text;
}

function showBanner(text) {
  const banner = document.getElementById("banner");
  banner.textContent = text || "";
  banner.classList.toggle("hidden", !text);
}

function render() {
  renderRefusals();
  if (document.getElementById("follow").checked || !document.getElementById("activity-rows").childElementCount) {
    renderActivity();
  }
  renderRules();
  renderProposals();
  renderSwitches();
}

async function refreshOverview() {
  state.overview = await api("/api/overview");
  if (!state.overview.audit) {
    showBanner("The proxy has no [audit] path, so there is no log of requests to show.");
  }
  render();
}

async function refreshAudit() {
  if (state.overview && !state.overview.audit) return;
  const query = state.next === null ? "/api/audit?last=2000" : `/api/audit?from=${state.next}`;
  const page = await api(query);
  if (state.next !== null && page.next < state.next) {
    state.entries = [];
  }
  state.next = page.next;
  if (page.entries.length) {
    state.entries.push(...page.entries.filter((entry) => entry && typeof entry === "object"));
    if (state.entries.length > MAX_ENTRIES) state.entries.splice(0, state.entries.length - MAX_ENTRIES);
    render();
  }
}

async function tick(load, label) {
  try {
    await load();
    setLive(true, `live · ${new Date().toLocaleTimeString()}`);
    showBanner(state.overview && !state.overview.audit ? "The proxy has no [audit] path, so there is no log of requests to show." : "");
  } catch (err) {
    setLive(false, `${label} failed`);
    showBanner(err.message);
  }
}

function selectTab(name) {
  state.tab = name;
  for (const button of document.querySelectorAll(".tabs button")) {
    button.setAttribute("aria-selected", button.dataset.tab === name ? "true" : "false");
  }
  for (const section of document.querySelectorAll(".tab")) {
    section.classList.toggle("hidden", section.id !== `tab-${name}`);
  }
}

function start() {
  for (const button of document.querySelectorAll(".tabs button")) {
    button.addEventListener("click", () => selectTab(button.dataset.tab));
  }
  for (const button of document.querySelectorAll("#activity-kinds button")) {
    button.addEventListener("click", () => {
      state.kind = button.dataset.kind;
      for (const other of document.querySelectorAll("#activity-kinds button")) {
        other.setAttribute("aria-pressed", other === button ? "true" : "false");
      }
      renderActivity();
    });
  }
  document.getElementById("refusal-filter").addEventListener("input", renderRefusals);
  document.getElementById("activity-filter").addEventListener("input", renderActivity);
  document.getElementById("rule-filter").addEventListener("input", renderRules);
  document.getElementById("follow").addEventListener("change", renderActivity);
  document.getElementById("off-form").addEventListener("submit", submitOff);

  tick(refreshOverview, "loading the rules").then(() => tick(refreshAudit, "loading the audit log"));
  setInterval(() => tick(refreshOverview, "loading the rules"), 5000);
  setInterval(() => tick(refreshAudit, "loading the audit log"), 2000);
}

document.addEventListener("DOMContentLoaded", start);
