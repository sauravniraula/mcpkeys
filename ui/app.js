"use strict";

const { invoke } = window.__TAURI__.core;
const call = (action, args = {}) => invoke("vault_request", { request: { action, ...args } });

const DOTS = "••••••••";

let state = null;
let view = "vault"; // vault, settings, connections, or access (of one connection)
let connectionId = null;
let selected = null; // key of the secret in the inspector
let panel = "details"; // details, edit or add
let shown = null; // the revealed value of the selected secret
let query = "";
let resultIndex = 0;
let toastTimer;

// ---- State

const groups = () => state.vault.groups;
const activeGroup = () => groups().find(({ name }) => name === state.vault.active_group);
const totalSecrets = () => groups().reduce((sum, group) => sum + group.secrets.length, 0);
const isOver = ({ expires_at: end }) => end !== null && end * 1000 <= Date.now();
const appsWithAccess = (group) =>
  state.vault.connections.filter((app) => app.permissions[group] && !isOver(app));

function say(message) {
  clearTimeout(toastTimer);
  $("toast").textContent = message ?? "";
  if (message) toastTimer = setTimeout(() => say(""), 5000);
}

const capitalize = (text) => text.charAt(0).toUpperCase() + text.slice(1);
const problem = (error) => capitalize(String(error));

async function refresh() {
  state = await call("state");
  render();
}

/** Run an action and redraw. Shows what went wrong and returns whether it worked. */
async function act(action, args) {
  try {
    const message = await call(action, args);
    await refresh();
    say(message);
    return true;
  } catch (error) {
    say(problem(error));
    return false;
  }
}

/** Pick up changes from the terminal and connected apps without losing typed text. */
async function sync() {
  if (!state?.vault || $("dialog").open || panel !== "details" || view === "access") return;
  const next = await call("state").catch(() => null);
  if (!next || JSON.stringify(next) === JSON.stringify(state)) return;
  if (!next.vault) return location.reload();
  state = next;
  shown = null;
  render();
}

// ---- Rendering

function render() {
  if (state.appearance === "system") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = state.appearance;

  $("login").hidden = Boolean(state.vault);
  $("app").hidden = !state.vault;
  if (!state.vault) return renderLogin();

  if (panel !== "add" && !activeGroup().secrets.includes(selected)) {
    selected = null;
    panel = "details";
  }
  if (view === "access" && !state.vault.connections.some(({ id }) => id === connectionId)) {
    view = "connections";
  }
  renderSidebar();
  renderMain();
  renderInspector();
}

function field(label, type, props = {}) {
  const input = el(type === "textarea" ? type : "input", {
    ...(type === "textarea" ? {} : { type }),
    autocomplete: "off",
    spellcheck: false,
    autocapitalize: "off",
    autocorrect: "off",
    ...props,
  });
  return { input, row: el("label", { className: "field" }, el("span", {}, label), input) };
}

const errorLine = () => el("p", { className: "error", role: "alert" });

function renderLogin() {
  const error = errorLine();
  const form = el("form");
  const touchId = state.touch_id === "on";

  async function submit(action, args) {
    error.textContent = "";
    form.inert = true;
    try {
      await call(action, args);
      await refresh();
    } catch (reason) {
      form.inert = false;
      error.textContent = String(reason).startsWith("invalid password")
        ? "That password is not right."
        : problem(reason);
      form.querySelector("input").focus();
    }
  }

  if (!state.vault_exists) {
    const password = field("Choose a password", "password", { required: true });
    const confirm = field("Type it again", "password", { required: true });
    form.append(
      el("h1", {}, "Create your vault"),
      password.row,
      confirm.row,
      el(
        "p",
        { className: "notice" },
        "MCPKeys can’t reset this password. If you lose it, the secrets in this vault are gone.",
      ),
      error,
      el("button", { className: "primary large" }, "Create vault"),
    );
    form.onsubmit = (event) => {
      event.preventDefault();
      submit("create", { password: password.input.value, confirm: confirm.input.value });
    };
  } else {
    const password = field(
      touchId ? "Or use your password" : "Vault password",
      "password",
      touchId ? { placeholder: "Password" } : {},
    );
    form.append(el("h1", {}, "Unlock your vault"));
    if (touchId) {
      form.append(
        el(
          "button",
          {
            type: "button",
            className: "primary large",
            onclick: () => submit("unlock_biometric"),
          },
          icon("fingerprint"),
          "Unlock with Touch ID",
        ),
      );
      password.row.append(
        el(
          "div",
          { className: "unlock-row" },
          password.input,
          el("button", { className: "secondary" }, "Unlock"),
        ),
      );
      form.append(password.row, error);
    } else {
      if (state.touch_id === "changed") {
        form.append(
          el(
            "div",
            { className: "notice" },
            el("strong", {}, "Touch ID is off"),
            "The fingerprints on this Mac changed. Unlock with your password, then turn Touch ID back on in Settings.",
          ),
        );
      }
      form.append(
        password.row,
        error,
        el("button", { className: "primary large" }, "Unlock"),
      );
    }
    form.onsubmit = (event) => {
      event.preventDefault();
      submit("unlock", { password: password.input.value });
    };
  }
  $("login-main").replaceChildren(form);
  form.querySelector("input").focus();
}

function open(next) {
  view = next;
  query = "";
  panel = "details";
  shown = null;
  render();
}

function renderSidebar() {
  const item = (label, count, current, onclick, iconName) =>
    el(
      "button",
      { className: "nav-item", title: label, "aria-current": current, onclick },
      iconName ? icon(iconName) : null,
      el("span", {}, label),
      count === null ? null : el("small", {}, String(count)),
    );
  const scroll = document.querySelector("#sidebar .list")?.scrollTop ?? 0;
  const list = el(
    "div",
    { className: "list" },
    ...groups().map(({ name, secrets }) =>
      item(
        name,
        secrets.length,
        view === "vault" && !query && name === state.vault.active_group,
        () => openGroup(name),
      ),
    ),
  );
  const add = el(
    "button",
    { title: "New group", "aria-label": "New group", onclick: () => editGroup(null) },
    icon("plus"),
  );
  $("sidebar").replaceChildren(
    el("div", { className: "brand" }, icon("mark"), "MCPKeys"),
    el("div", { className: "groups-heading" }, el("span", {}, "Groups"), add),
    list,
    el(
      "div",
      { className: "bottom" },
      item(
        "Connections",
        state.vault.connections.length + state.vault.api_keys.length,
        view === "connections" || view === "access",
        () => open("connections"),
        "plug",
      ),
      item("Settings", null, view === "settings", () => open("settings"), "settings"),
      item("Lock", null, false, lockVault, "lock"),
    ),
  );
  list.scrollTop = scroll;
}

async function openGroup(name) {
  view = "vault";
  query = "";
  selected = null;
  panel = "details";
  shown = null;
  if (name === state.vault.active_group) render();
  else await act("switch_group", { name });
}

async function lockVault() {
  await call("lock");
  // Reloading drops every secret held by the page.
  location.reload();
}

function renderMain() {
  $("main").className = view === "vault" && query ? "searching" : "";
  if (view === "settings") return $("main").replaceChildren(settingsPane());
  if (view === "connections") return $("main").replaceChildren(connectionsPane());
  if (view === "access") return $("main").replaceChildren(accessPane());
  if (query) return renderSearch();

  const { name, secrets } = activeGroup();
  const scroll = document.querySelector("#main .scroll")?.scrollTop ?? 0;
  const add = () => {
    panel = "add";
    selected = null;
    render();
  };
  const newVault = totalSecrets() === 0 && groups().length === 1;
  const header = el(
    "div",
    { className: "vault-header" },
    el("h1", { title: name }, name),
    // The default group always exists.
    name === "default"
      ? null
      : button("Edit group", "quiet-button compact", () => editGroup(name)),
    button("Add secret", "primary compact", add),
  );
  const content = secrets.length
    ? el(
        "div",
        { className: "scroll" },
        el("div", { className: "secrets" }, ...secrets.map((key) => secretRow(name, key))),
      )
    : el(
        "div",
        { className: "empty" },
        el("h1", {}, "No secrets yet"),
        el(
          "p",
          { className: "muted" },
          "A secret is a name and a value, such as DATABASE_URL and its connection string. Use groups to keep projects and environments apart.",
        ),
        el(
          "div",
          { className: "row" },
          newVault ? button("Add secret", "primary", add) : null,
          newVault ? button("Import a vault", "secondary", () => transferVault(false)) : null,
        ),
      );
  $("main").replaceChildren(
    ...(newVault ? [] : [header, searchField()]),
    content,
    ...(newVault && state.touch_id === "off" && !state.touch_id_declined ? [touchIdOffer()] : []),
  );
  content.scrollTop = scroll;
}

function touchIdOffer() {
  return el(
    "div",
    { className: "offer" },
    icon("fingerprint"),
    el(
      "div",
      {},
      el("strong", {}, "Unlock with your fingerprint next time?"),
      el("p", {}, "MCPKeys never sees your fingerprint. Your Mac checks it and says yes or no."),
    ),
    button("Not now", "quiet-button", () => act("decline_biometric")),
    button("Turn on Touch ID", "primary", () => act("set_biometric", { enabled: true })),
  );
}

/** Copy, and say so on the button that was pressed. */
async function copyFrom(target, action, args) {
  const label = target.textContent;
  try {
    await call(action, args);
    target.textContent = "Copied";
    setTimeout(() => (target.textContent = label), 1200);
  } catch (error) {
    say(problem(error));
  }
}

const copyButton = (label, className, action, args) => {
  const target = button(label, className, () => copyFrom(target, action, args));
  return target;
};

function secretRow(group, key) {
  return el(
    "div",
    { className: `secret${key === selected ? " selected" : ""}` },
    el(
      "button",
      { className: "open", title: key, onclick: () => selectSecret(key) },
      el("span", {}, key),
      el("i", { "aria-hidden": "true" }, DOTS),
    ),
    copyButton("Copy", "copy", "copy_secret", { group, key }),
  );
}

function selectSecret(key) {
  selected = key;
  panel = "details";
  shown = null;
  render();
  document.querySelector(".secret.selected .open")?.focus({ preventScroll: true });
}

// ---- Search

function searchField() {
  const input = el("input", {
    placeholder: `Search all ${plural(totalSecrets(), "secret")}`,
    value: query,
    autocomplete: "off",
    spellcheck: false,
    "aria-label": "Search all secrets",
  });
  input.oninput = () => {
    const wasSearching = Boolean(query);
    query = input.value;
    resultIndex = 0;
    if (wasSearching && query) return renderResults();
    panel = "details";
    render();
    document.querySelector(".search input")?.focus();
  };
  input.onkeydown = (event) => {
    if (event.key === "Escape") {
      event.preventDefault();
      query = "";
      render();
    } else if (query && (event.key === "ArrowDown" || event.key === "ArrowUp")) {
      event.preventDefault();
      const last = searchResults().length - 1;
      const step = event.key === "ArrowDown" ? 1 : -1;
      resultIndex = Math.max(0, Math.min(last, resultIndex + step));
      renderResults();
    } else if (query && event.key === "Enter") {
      event.preventDefault();
      document.querySelector(".result.selected .primary")?.click();
    }
  };
  const hint = query ? "Esc to clear" : state.mac ? "⌘K" : "Ctrl K";
  return el("div", { className: "search" }, input, el("small", {}, hint));
}

function searchResults() {
  const wanted = query.trim().toLowerCase();
  return groups().flatMap(({ name, secrets }) =>
    secrets
      .filter((key) => key.toLowerCase().includes(wanted))
      .map((key) => ({ group: name, key })),
  );
}

function renderSearch() {
  $("main").replaceChildren(
    searchField(),
    el("div", { className: "scroll" }, el("div", { className: "results" })),
  );
  renderResults();
}

function renderResults() {
  const results = searchResults();
  const inGroups = new Set(results.map(({ group }) => group)).size;
  const wanted = query.trim();
  const title = results.length
    ? `${plural(results.length, "secret")} in ${plural(inGroups, "group")} ${results.length === 1 ? "has" : "have"} “${wanted}” in ${results.length === 1 ? "its" : "their"} name`
    : `No secret has “${wanted}” in its name`;
  document
    .querySelector(".results")
    .replaceChildren(
      el("h2", { role: "status" }, title),
      ...results.map((result, index) => resultRow(result, index)),
    );
  document.querySelector(".result.selected")?.scrollIntoView({ block: "nearest" });
}

function resultRow({ group, key }, index) {
  const start = key.toLowerCase().indexOf(query.trim().toLowerCase());
  const end = start + query.trim().length;
  const label = [key.slice(0, start), el("b", {}, key.slice(start, end)), key.slice(end)];
  const name = el(
    "button",
    {
      className: "name",
      title: "Open this secret",
      onclick: async () => {
        await openGroup(group);
        selectSecret(key);
      },
    },
    ...label,
  );
  const show = button("Show", "action", async () => {
    if (show.textContent === "Hide") {
      name.replaceChildren(...label);
      show.textContent = "Show";
      return;
    }
    try {
      name.replaceChildren(await call("get_secret", { group, key }));
      show.textContent = "Hide";
    } catch (error) {
      say(problem(error));
    }
  });
  return el(
    "div",
    { className: `result${index === resultIndex ? " selected" : ""}` },
    name,
    el("div", { className: "where" }, el("span", { className: "tag" }, group)),
    el("span", { className: "hint" }, "Press Return to copy"),
    show,
    copyButton("Copy", "action copy", "copy_secret", { group, key }),
    copyButton("Copy", "primary compact", "copy_secret", { group, key }),
  );
}

// ---- Inspector

function renderInspector() {
  const inspector = $("inspector");
  inspector.hidden = view !== "vault" || Boolean(query) || (panel !== "add" && selected === null);
  if (inspector.hidden) return inspector.replaceChildren();
  if (panel === "details") inspector.replaceChildren(...secretDetails());
  else secretForm(inspector);
}

function secretDetails() {
  const { name: group } = activeGroup();
  const key = selected;
  const apps = appsWithAccess(group);
  const toggle = button(shown === null ? "Show" : "Hide", "", async () => {
    try {
      shown = shown === null ? await call("get_secret", { group, key }) : null;
      renderInspector();
    } catch (error) {
      say(problem(error));
    }
  });
  const quoted = /^[\w.@%+:,-]+$/.test(key) ? key : `'${key.replaceAll("'", "'\\''")}'`;
  return [
    el(
      "div",
      { className: "body" },
      el("h2", { className: "mono" }, key),
      el(
        "section",
        {},
        el("h3", {}, "Value"),
        el(
          "div",
          { className: "value" },
          el("code", { className: shown === null ? "" : "shown" }, shown ?? DOTS + DOTS),
          toggle,
        ),
        copyButton("Copy value", "primary wide", "copy_secret", { group, key }),
      ),
      apps.length
        ? el(
            "section",
            {},
            el("h3", {}, "Connected apps with access"),
            ...apps.map((app) =>
              el(
                "div",
                { className: "line" },
                el("div", {}, app.name),
                el("span", {}, ACCESS[app.permissions[group]]),
              ),
            ),
          )
        : null,
      el(
        "section",
        {},
        el("h3", {}, "In the terminal"),
        el("div", { className: "code" }, `mcpkeys get ${quoted}`),
      ),
    ),
    el(
      "div",
      { className: "actions between" },
      button("Delete secret", "quiet-button compact", () => deleteSecret(group, key)),
      button("Edit", "secondary compact", () => {
        panel = "edit";
        renderInspector();
      }),
    ),
  ];
}

async function secretForm(inspector) {
  const { name: group } = activeGroup();
  const key = selected;
  const adding = panel === "add";
  let current = "";
  if (!adding) {
    try {
      current = await call("get_secret", { group, key });
    } catch (error) {
      panel = "details";
      return say(problem(error));
    }
    if (panel !== "edit" || selected !== key) return;
  }
  const name = field("Name", "text", { className: "mono", value: key ?? "", required: true });
  const value = field("Value", "textarea", { className: "mono", value: current });
  const choice = el(
    "select",
    {},
    ...groups().map((other) =>
      el("option", { value: other.name, selected: other.name === group }, other.name),
    ),
  );
  const hint = el("p", { className: "hint" });
  const updateHint = () => {
    const apps = appsWithAccess(choice.value).map((app) => app.name);
    const verb = apps.length === 1 ? ["gets", "its"] : ["get", "their"];
    hint.textContent = apps.length
      ? `${listOf(apps)} ${verb[0]} the new value on ${verb[1]} next request.`
      : "";
    hint.hidden = !apps.length;
  };
  choice.onchange = updateHint;
  updateHint();
  const error = errorLine();
  const form = el(
    "form",
    { className: "body" },
    el("h2", {}, adding ? "Add secret" : "Edit secret"),
    name.row,
    value.row,
    el("label", { className: "field" }, el("span", {}, "Group"), withChevron(choice)),
    hint,
    error,
  );
  form.id = "secret-form";
  form.onsubmit = async (event) => {
    event.preventDefault();
    const next = { group: choice.value, key: name.input.value, value: value.input.value };
    try {
      if (adding) await call("add_secret", next);
      else {
        await call("update_secret", {
          group,
          key,
          new_group: next.group,
          new_key: next.key,
          value: next.value,
        });
      }
      if (next.group !== group) await call("switch_group", { name: next.group });
      panel = "details";
      selected = next.key;
      shown = null;
      await refresh();
    } catch (reason) {
      error.textContent = problem(reason);
    }
  };
  const save = el("button", { className: "primary compact" }, "Save secret");
  save.setAttribute("form", "secret-form");
  inspector.replaceChildren(
    form,
    el(
      "div",
      { className: "actions end" },
      button("Cancel", "secondary compact", () => {
        panel = "details";
        render();
      }),
      save,
    ),
  );
  (adding ? name : value).input.focus();
}

function deleteSecret(group, key) {
  openDialog({
    title: `Delete ${key}?`,
    text: "You can’t undo this.",
    cancel: "Keep secret",
    confirm: "Delete secret",
    submit: () => call("delete_secret", { group, key }),
  });
}

// ---- Settings

const setting = (title, text, ...controls) =>
  el(
    "div",
    { className: "setting" },
    el("div", {}, el("strong", {}, title), text ? el("p", {}, text) : null),
    ...controls,
  );

const switchButton = (label, on, onclick) =>
  el("button", {
    type: "button",
    className: "switch",
    role: "switch",
    "aria-checked": on,
    "aria-label": label,
    onclick,
  });

function settingsPane() {
  const on = state.touch_id === "on";
  return el(
    "div",
    { className: "pane" },
    el("h1", {}, "Settings"),
    state.touch_id === "unavailable"
      ? null
      : setting(
          "Unlock with Touch ID",
          state.touch_id === "changed"
            ? "It is off because the fingerprints on this Mac changed. Turn it on again to use the new ones."
            : "Works in the app and in the terminal. Deleting a group or changing the password still needs the password.",
          switchButton("Unlock with Touch ID", on, () => act("set_biometric", { enabled: !on })),
        ),
    state.mac
      ? setting(
          "Always running",
          "Opens at login and stays in the menu bar when you close the window, so connected apps can reach it. After a login, unlock it once.",
          switchButton("Always running", state.always_running, () =>
            act("set_always_running", { enabled: !state.always_running }),
          ),
        )
      : null,
    setting(
      "Appearance",
      "",
      segments(
        "Appearance",
        [
          ["system", state.mac ? "Same as Mac" : "Same as system"],
          ["light", "Light"],
          ["dark", "Dark"],
        ],
        state.appearance,
        { onchange: (appearance) => act("set_appearance", { appearance }) },
      ),
    ),
    setting(
      "Vault password",
      "MCPKeys can’t reset it for you.",
      button("Change password", "secondary", changePassword),
    ),
    setting(
      "Move your vault",
      "An export is one encrypted file with its own password. Importing one replaces everything here.",
      el(
        "div",
        { className: "row" },
        button("Export", "secondary", () => transferVault(true)),
        button("Import", "secondary", () => transferVault(false)),
      ),
    ),
  );
}

// ---- Connections

/** "4 minutes ago", "yesterday", "12 December" */
function formatAgo(seconds) {
  const past = Date.now() / 1000 - seconds;
  if (past < 90) return "just now";
  if (past < 3600) return `${plural(Math.round(past / 60), "minute")} ago`;
  const midnight = new Date().setHours(0, 0, 0, 0) / 1000;
  if (seconds >= midnight) return `${plural(Math.round(past / 3600), "hour")} ago`;
  if (seconds >= midnight - 86400) return "yesterday";
  return formatDate(seconds);
}

function connectionsPane() {
  const { server, vault } = state;
  const apps = [...vault.connections].sort((a, b) => b.connected_at - a.connected_at);
  const nothing = !apps.length && !vault.api_keys.length;
  const status = setting(
    `MCP server is ${server.on ? "on" : "off"}`,
    server.error
      ? `It could not start: ${server.error}.`
      : "Only apps on this computer can reach it. It stays on while MCPKeys is locked, but apps can’t open anything until you unlock it.",
    switchButton("MCP server", server.on, () => act("set_mcp_server", { enabled: !server.on })),
  );
  status.classList.add("server");
  const code = (text) => el("div", { className: "code" }, text);
  const address = el(
    "div",
    { className: "address" },
    code(server.address),
    copyButton("Copy address", "primary", "copy", { text: server.address }),
  );
  return el(
    "div",
    { className: "pane connections" },
    el("h1", {}, "Connections"),
    status,
    ...apps.map(connectionRow),
    ...vault.api_keys.map(apiKeyRow),
    nothing
      ? el(
          "div",
          { className: "connect-app first" },
          el("h2", {}, "No app can open your vault"),
          el(
            "p",
            {},
            "To let an AI agent use a secret, give the agent this address. It opens your browser, and you choose which groups it gets. There is no key to copy or paste.",
          ),
          address,
          el("h3", {}, "In Claude Code, run"),
          code(`claude mcp add --transport http mcpkeys ${server.address}`),
          el("h3", {}, "In Cursor, add to mcp.json"),
          code(`"mcpkeys": { "url": "${server.address}" }`),
        )
      : el(
          "div",
          { className: "connect-app" },
          el("h2", {}, "Connect another app"),
          el("p", {}, "Give it this address. It opens your browser so you can choose what it gets."),
          address,
        ),
  );
}

const accessTags = (permissions) =>
  el(
    "div",
    { className: "tags" },
    ...Object.entries(permissions).map(([group, access]) =>
      el(
        "span",
        { className: "tag" },
        el("strong", {}, group),
        `\u2002${ACCESS[access].toLowerCase()}`,
      ),
    ),
    Object.keys(permissions).length ? null : el("span", { className: "tag" }, "no groups"),
  );

function connectionRow(app) {
  const used = app.last_used_at ? `Used ${formatAgo(app.last_used_at)}.` : "Not used yet.";
  const end = app.expires_at
    ? `Access ${isOver(app) ? "ended" : "ends"} ${formatDate(app.expires_at)}.`
    : `Connected ${formatDate(app.connected_at)}.`;
  return el(
    "div",
    { className: "connection" },
    el(
      "div",
      {},
      el("h2", {}, app.name),
      el("p", {}, `${used} ${end}`),
      accessTags(app.permissions),
    ),
    button("Change access", "secondary", () => {
      connectionId = app.id;
      open("access");
    }),
  );
}

/** Keys made before apps could sign in. They work until they are deleted. */
function apiKeyRow(key) {
  const end = key.expires_at
    ? ` ${isOver(key) ? "Ended" : "Ends"} ${formatDate(key.expires_at)}.`
    : "";
  return el(
    "div",
    { className: "connection" },
    el(
      "div",
      {},
      el("h2", {}, key.name),
      el("p", {}, `API key from an earlier version of KS.${end}`),
      accessTags(key.permissions),
    ),
    button("Delete key", "secondary", () =>
      openDialog({
        title: `Delete ${key.name}?`,
        text: "Apps that use this API key lose access right away. They can connect again with the address on this page.",
        confirm: "Delete key",
        submit: () => call("delete_api_key", { id: key.id }),
      }),
    ),
  );
}

function accessPane() {
  const app = state.vault.connections.find(({ id }) => id === connectionId);
  const { rows, chosen } = accessRows(
    groups().map(({ name, secrets }) => ({ name, count: secrets.length })),
    app.permissions,
  );
  const lasts = lastsRow(app.expires_at);
  const error = errorLine();
  const form = el(
    "form",
    { className: "access-form" },
    ...rows,
    lasts.row,
    error,
    el(
      "div",
      { className: "row between footer-row" },
      el(
        "div",
        { className: "row" },
        el("button", { className: "primary" }, "Save access"),
        button("Cancel", "secondary", () => open("connections")),
      ),
      button(`Disconnect ${app.name}`, "quiet-button", () => disconnect(app)),
    ),
  );
  form.onsubmit = async (event) => {
    event.preventDefault();
    const days = Number(lasts.select.value);
    try {
      await call("change_access", {
        id: app.id,
        permissions: chosen,
        lasts: days ? { days } : lasts.select.value,
      });
      view = "connections";
      await refresh();
    } catch (reason) {
      error.textContent = problem(reason);
    }
  };
  return el(
    "div",
    { className: "pane connections" },
    el("h1", {}, app.name),
    el("p", { className: "muted" }, "Changes count from its next request. It stays signed in."),
    form,
  );
}

function disconnect(app) {
  const open = Object.keys(app.permissions);
  openDialog({
    title: `Disconnect ${app.name}?`,
    text: `It loses ${listOf(open) || "its access"} right away. To use ${open.length === 1 ? "it" : "them"} again it has to ask you. Secrets it already read may still be on this computer.`,
    confirm: "Disconnect",
    submit: () => call("disconnect", { id: app.id }),
  });
}

// ---- Dialogs

/**
 * Show a modal form. `submit` may return a message; if it throws, the error is
 * shown and the dialog stays open.
 */
function openDialog({ title, text, body = [], extra, confirm, cancel = "Cancel", submit }) {
  const dialog = $("dialog");
  const form = $("dialog-form");
  const error = errorLine();
  const confirmButton = el("button", { className: "primary" }, confirm);
  form.replaceChildren(
    el("h2", {}, title),
    ...(text ? [el("p", {}, text)] : []),
    ...body,
    error,
    el(
      "div",
      { className: "actions" },
      extra,
      button(cancel, "secondary", () => dialog.close()),
      confirmButton,
    ),
  );
  form.onsubmit = async (event) => {
    event.preventDefault();
    if (confirmButton.disabled) return;
    confirmButton.disabled = true;
    error.textContent = "";
    try {
      const message = await submit();
      dialog.close();
      await refresh();
      say(message);
    } catch (reason) {
      error.textContent = problem(reason);
    } finally {
      confirmButton.disabled = false;
    }
  };
  if (!dialog.open) dialog.showModal();
  form.querySelector("input")?.focus();
}

// Do not leave passwords in the page. The event arrives late, so another
// dialog may already be open.
$("dialog").addEventListener("close", () => {
  if (!$("dialog").open) $("dialog-form").replaceChildren();
});

function editGroup(current) {
  const name = field("Name", "text", { value: current ?? "", required: true });
  openDialog({
    title: current ? "Edit group" : "New group",
    body: [name.row],
    extra: current ? button("Delete group", "quiet-button", () => deleteGroup(current)) : null,
    confirm: current ? "Save name" : "Create group",
    submit: async () => {
      if (current) return call("rename_group", { name: current, new_name: name.input.value });
      await call("create_group", { name: name.input.value });
      view = "vault";
      query = "";
      selected = null;
      panel = "details";
    },
  });
}

function deleteGroup(name) {
  const count = groups().find((group) => group.name === name).secrets.length;
  const apps = appsWithAccess(name).map((app) => app.name);
  const password = field("Vault password", "password", { required: true });
  openDialog({
    title: count ? `Delete ${name} and its ${plural(count, "secret")}?` : `Delete ${name}?`,
    text: [
      apps.length
        ? `${listOf(apps)} ${apps.length === 1 ? "loses" : "lose"} access to this group too.`
        : "",
      "You can’t undo this.",
      state.touch_id === "on"
        ? "Touch ID isn’t enough here, so enter your password."
        : "Enter your password to continue.",
    ]
      .filter(Boolean)
      .join(" "),
    body: [password.row],
    cancel: "Keep group",
    confirm: "Delete group",
    submit: () => call("delete_group", { name, password: password.input.value }),
  });
}

function changePassword() {
  const current = field("Current password", "password", { required: true });
  const next = field("New password", "password", { required: true });
  const again = field("Type the new one again", "password", { required: true });
  openDialog({
    title: "Change vault password",
    body: [
      current.row,
      next.row,
      again.row,
      ...(state.touch_id === "on"
        ? [el("p", { className: "small" }, "Touch ID stays on and moves to the new password.")]
        : []),
    ],
    confirm: "Change password",
    submit: () =>
      call("change_password", {
        current: current.input.value,
        new: next.input.value,
        confirm: again.input.value,
      }),
  });
}

async function transferVault(isExport) {
  let path;
  try {
    path = await invoke("choose_file", { export: isExport });
    // The vault may have changed while the file dialog was open.
    if (path) await refresh();
  } catch (error) {
    return say(problem(error));
  }
  if (!path || !state.vault) return;
  const file = path.split(/[\\/]/).at(-1);
  const password = field(isExport ? "Export password" : "Password for this export", "password", {
    required: true,
  });
  const count = groups().length;
  const lost =
    `Importing ${file} removes the ${count === 1 ? "group" : `${count} groups`} you have now and puts the exported ones in ${count === 1 ? "its" : "their"} place.` +
    (state.vault.connections.length ? " Connected apps have to ask again." : "");
  openDialog({
    title: isExport ? "Export vault" : "Replace this vault?",
    text: isExport
      ? `Choose a password for ${file}. You need it to import the file later.`
      : lost,
    body: [password.row],
    confirm: isExport ? "Export vault" : "Replace vault",
    submit: async () => {
      const message = await call(isExport ? "export" : "import", {
        password: password.input.value,
      });
      if (!isExport) {
        selected = null;
        shown = null;
      }
      return message;
    },
  });
}

// ---- Wiring

document.addEventListener("keydown", (event) => {
  const command = state?.mac ? event.metaKey : event.ctrlKey;
  if (command && event.key.toLowerCase() === "k" && state?.vault && !$("dialog").open) {
    event.preventDefault();
    if (view !== "vault") open("vault");
    document.querySelector(".search input")?.focus();
  }
});
window.addEventListener("focus", sync);
setInterval(() => {
  if (view === "connections" && document.visibilityState === "visible") sync();
}, 3000);

refresh().catch((error) => say(problem(error)));
