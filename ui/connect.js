"use strict";
// The page an app opens in the browser to ask for access.

const base = location.pathname.replace(/\/$/, "");

async function send(path, body) {
  const response = await fetch(`${base}/${path}`, {
    method: body ? "POST" : "GET",
    headers: body ? { "Content-Type": "application/json" } : {},
    body: body && JSON.stringify(body),
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(result.message ?? "MCPKeys did not answer. Try again.");
  return result;
}

/** Follow the request until the app has picked up the answer, or for `seconds`. */
async function settled(seconds) {
  let request;
  for (let i = 0; i < seconds * 4; i++) {
    request = await send("state");
    if (request.stage !== "waiting") return request;
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  return request;
}

/** Hand the answer to the app, and keep this page open to show the result. */
async function deliver(redirect) {
  const { protocol, hostname } = new URL(redirect);
  if (protocol === "http:" && ["localhost", "127.0.0.1"].includes(hostname)) {
    try {
      await fetch(redirect, { mode: "no-cors" });
      return;
    } catch {
      // The app may have the answer already, with only its own page blocked.
      if ((await settled(2)).stage !== "waiting") return;
    }
  }
  location.href = redirect;
}

function show(title, subtitle, caution, ...content) {
  document.title = `${title} | MCPKeys`;
  $("title").textContent = title;
  $("subtitle").textContent = subtitle;
  $("caution").textContent = caution;
  $("main").replaceChildren(...content);
}

function showAsking(request) {
  const { name } = request;
  const { rows, chosen } = accessRows(request.groups);
  const lasts = lastsRow();
  const error = el("p", { className: "error", role: "alert" });
  const password = el("input", {
    type: "password",
    placeholder: "Vault password",
    autocomplete: "off",
    "aria-label": "Vault password",
  });
  const fingerprint = icon("fingerprint");
  const label = el("span");
  const connect = el("button", { className: "primary large wide" }, fingerprint, label);
  const other = button("", "link", () => usePassword(password.hidden));

  function usePassword(on) {
    password.hidden = !on;
    fingerprint.toggleAttribute("hidden", on);
    label.textContent = on ? "Connect" : "Connect with Touch ID";
    other.textContent = on ? "Use Touch ID instead" : "Use password instead";
    if (on) password.focus();
  }

  async function answer(path, body) {
    error.textContent = "";
    form.inert = true;
    try {
      const { redirect } = await send(path, body);
      await deliver(redirect);
      showResult(await settled(30));
    } catch (reason) {
      form.inert = false;
      error.textContent = reason.message;
      password.value = "";
      const latest = await send("state").catch(() => request);
      if (latest.stage !== "asking") showResult(latest);
    }
  }

  const form = el(
    "form",
    { className: "asking" },
    el("h2", {}, `What may ${name} open?`),
    ...rows,
    lasts.row,
    password,
    connect,
    error,
    el(
      "div",
      { className: "row between" },
      other,
      button("Don’t connect", "link", () => answer("deny", {})),
    ),
  );
  form.onsubmit = (event) => {
    event.preventDefault();
    if (!Object.keys(chosen).length) {
      error.textContent = "Choose at least one group.";
      return;
    }
    answer("approve", {
      permissions: chosen,
      days: Number(lasts.select.value) || null,
      password: password.hidden ? null : password.value,
    });
  };

  show(
    `${name} is asking to open your vault`,
    "Choose the groups it may use. It can’t see the others, not even their names.",
    `The app chose the name “${name}” itself. Only continue if you just started this. ` +
      `Afterwards you go back to ${request.return_to}.`,
    form,
  );
  usePassword(!request.touch_id);
  other.hidden = !request.touch_id;
}

function showResult({ stage, name = "the app", permissions, expires_at: end }) {
  const line = (left, right, className = "line") =>
    el("div", { className }, el("strong", {}, left), el("span", {}, right));

  if (stage === "connected") {
    show(
      `${name} is connected`,
      `You can close this tab and go back to ${name}.`,
      "",
      el("h2", {}, `What ${name} can open`),
      ...Object.entries(permissions).map(([group, access]) => line(group, ACCESS[access])),
      line("Access lasts", end ? `Until ${formatDate(end)}` : "Until you remove it"),
      el(
        "p",
        { className: "muted after" },
        "Change or remove this access under Connections in MCPKeys.",
      ),
    );
    return;
  }

  const denied = stage === "denied";
  show(
    denied ? `${name} is not connected` : "This request timed out",
    denied
      ? "Nothing was shared. You can close this tab."
      : `Nothing was shared. Go back to ${name} and connect again.`,
    "",
    el("h2", {}, "To try again"),
    line("1", `Close this tab and go back to ${name}.`, "line step"),
    line("2", "Connect to MCPKeys again. A new page opens here.", "line step"),
  );
}

$("footer").append(icon("mark"), "MCPKeys on this computer");
send("state")
  .then((request) => (request.stage === "asking" ? showAsking(request) : showResult(request)))
  .catch(() => showResult({ stage: "expired" }));
