// Small helpers for building the page. Text is always set as text, never as HTML.

const SVG = "http://www.w3.org/2000/svg";
const PROPERTIES = new Set(["checked", "selected", "disabled", "open", "multiple"]);

function fill(element, attributes, children) {
  for (const [name, value] of Object.entries(attributes)) {
    if (value === null || value === undefined || value === false) continue;
    if (name.startsWith("on")) element.addEventListener(name.slice(2), value);
    else if (name === "value") continue;
    else if (PROPERTIES.has(name)) element[name] = value;
    else element.setAttribute(name, value === true ? "" : value);
  }
  for (const child of children.flat(Infinity)) {
    if (child !== null && child !== undefined && child !== false) {
      element.append(child);
    }
  }
  // after the children, so that a <select> already has its options
  if (attributes.value !== null && attributes.value !== undefined) {
    element.value = attributes.value;
  }
  return element;
}

// element.append() that skips null and false and accepts lists, as h() does
export function add(element, ...children) {
  return fill(element, {}, children);
}

export function h(tag, attributes = {}, ...children) {
  return fill(document.createElement(tag), attributes, children);
}

export function s(tag, attributes = {}, ...children) {
  return fill(document.createElementNS(SVG, tag), attributes, children);
}

export function button(label, onclick, attributes = {}) {
  return h("button", { type: "button", onclick, ...attributes }, label);
}

// options: [[value, label], ...]
export function select(options, value, onchange, attributes = {}) {
  return h(
    "select",
    { value, onchange: (e) => onchange(e.target.value), ...attributes },
    options.map(([v, label]) => h("option", { value: v }, label)),
  );
}

export function field(label, control, hint) {
  return h(
    "label",
    { class: "field" },
    h("span", {}, label),
    control,
    hint ? h("small", {}, hint) : null,
  );
}

export function checkbox(label, checked, onchange, attributes = {}) {
  return h(
    "label",
    { class: "check" },
    h("input", {
      type: "checkbox",
      checked,
      onchange: (e) => onchange(e.target.checked),
      ...attributes,
    }),
    h("span", {}, label),
  );
}

export function table(headers, rows, attributes = {}) {
  return h(
    "div",
    { class: "table-scroll" },
    h(
      "table",
      attributes,
      h("thead", {}, h("tr", {}, headers.map((c) => h("th", {}, c)))),
      h(
        "tbody",
        {},
        rows.map((row) =>
          Array.isArray(row) ? h("tr", {}, row.map((c) => h("td", {}, c))) : row,
        ),
      ),
    ),
  );
}

export function badge(text, kind = "", title = null) {
  return h("span", { class: `badge ${kind}`, title }, text);
}

export const who = (member) => (member === null ? "controller" : `u${member}`);
export const keyName = (ref) => `k${ref.node}.${ref.version}`;

// {payload, payload}_wrapper
export function wrapName(wrap) {
  return h(
    "span",
    { class: "wrap-name" },
    "{",
    wrap.payloads.map(keyName).join(", "),
    "}",
    h("sub", {}, keyName(wrap.wrapper)),
  );
}

export function eventText(event) {
  return `${event.kind} u${event.member}`;
}

export function eventsText(events, epoch) {
  if (epoch === 0) return `initial group of ${events.length}`;
  if (events.length <= 3) return events.map(eventText).join(", ");
  return `batch of ${events.length} events`;
}

// A short form of a long hex or decimal string, with the whole value on hover.
export function long(text, size = 24) {
  if (text === null || text === undefined) return "—";
  if (text.length <= size) return h("code", {}, text);
  return h("code", { title: text, class: "long" }, `${text.slice(0, size)}…`);
}

// A key as the server sent it: its fingerprint, and its value if reveal is on.
export function keyShown(key) {
  return h(
    "span",
    { class: "key" },
    h("code", { class: "fp" }, key.fp),
    key.value ? h("code", { class: "secret", title: "key value" }, key.value) : null,
    key.number ? h("code", { class: "secret" }, `= ${key.number}`) : null,
  );
}

export function save(name, blob) {
  const url = URL.createObjectURL(blob);
  const link = h("a", { href: url, download: name });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export class ApiError extends Error {
  constructor(message, status, state) {
    super(message);
    this.status = status;
    this.state = state;
  }
}

export async function api(path, body) {
  const options =
    body === undefined
      ? {}
      : {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        };
  let response;
  try {
    response = await fetch(path, options);
  } catch {
    throw new ApiError("the server does not answer (is it still running?)", 0);
  }
  const result = await response.json().catch(() => ({}));
  if (!response.ok) {
    const message = result.error || `request failed (${response.status})`;
    throw new ApiError(message, response.status, result.state);
  }
  return result;
}

export const query = (parameters) =>
  new URLSearchParams(
    Object.entries(parameters).filter(
      ([, v]) => v !== null && v !== undefined && v !== "",
    ),
  ).toString();
