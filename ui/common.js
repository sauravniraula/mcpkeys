"use strict";
// Shared by the app (index.html) and the permission page (connect.html).

const $ = (id) => document.getElementById(id);
const ICONS = new URL("icons.svg", document.currentScript.src).pathname;

/** Create an element. Text is always set as text, never parsed as HTML. */
function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(props)) {
    if (name.includes("-") || name === "role") node.setAttribute(name, value);
    else node[name] = value;
  }
  node.append(...children.filter((child) => child !== null && child !== undefined));
  return node;
}

function icon(name) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
  use.setAttribute("href", `${ICONS}#${name}`);
  svg.setAttribute("class", "icon");
  svg.setAttribute("aria-hidden", "true");
  svg.append(use);
  return svg;
}

const button = (label, className, onclick) =>
  el("button", { type: "button", className, onclick }, label);

const plural = (count, word) => `${count} ${word}${count === 1 ? "" : "s"}`;

/** "a", "a and b", "a, b and c" */
function listOf(names) {
  if (names.length < 2) return names.join("");
  return `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`;
}

function formatDate(seconds) {
  const date = new Date(seconds * 1000);
  const year = date.getFullYear() === new Date().getFullYear() ? undefined : "numeric";
  return date.toLocaleDateString("en-GB", { day: "numeric", month: "long", year });
}

const ACCESS = { read_only: "Read", read_write: "Read and write" };

const withChevron = (select) =>
  el("span", { className: "select" }, select, icon("chevron"));

/** One choice out of a few, side by side. `quiet` is the choice that means "nothing". */
function segments(label, options, value, { quiet, onchange }) {
  const name = `segments-${Math.random()}`;
  return el(
    "div",
    { className: "segments", role: "radiogroup", "aria-label": label },
    ...options.map(([option, text]) =>
      el(
        "label",
        { className: option === quiet ? "quiet" : "" },
        el("input", {
          type: "radio",
          name,
          value: option,
          checked: option === value,
          onchange: () => onchange(option),
        }),
        el("span", {}, text),
      ),
    ),
  );
}

/** Rows that set what an app may do with each group. `chosen` follows the user. */
function accessRows(groups, permissions = {}) {
  const chosen = { ...permissions };
  const rows = groups.map(({ name, count }) =>
    el(
      "div",
      { className: "access-row" },
      el("strong", { title: name }, name),
      el("small", {}, plural(count, "secret")),
      segments(
        `Access to ${name}`,
        [["none", "None"], ...Object.entries(ACCESS)],
        chosen[name] ?? "none",
        {
          quiet: "none",
          onchange: (value) => {
            if (value === "none") delete chosen[name];
            else chosen[name] = value;
          },
        },
      ),
    ),
  );
  return { rows, chosen };
}

/** How long access lasts. `current` is the end that is already set, if any. */
function lastsRow(current) {
  const select = el(
    "select",
    { "aria-label": "Access lasts" },
    current ? el("option", { value: "unchanged" }, `Until ${formatDate(current)}`) : null,
    el("option", { value: "until_removed" }, "Until I remove it"),
    el("option", { value: "1" }, "1 day"),
    el("option", { value: "7" }, "7 days"),
    el("option", { value: "30" }, "30 days"),
  );
  const row = el("div", { className: "access-row lasts" }, el("strong", {}, "Access lasts"), withChevron(select));
  return { row, select };
}
