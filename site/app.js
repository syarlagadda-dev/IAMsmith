// Everything the server sends is treated as text and never as markup. What you approve is drawn
// from the exact text that is sent when you press Build, using the catalog shipped with this page.

const setting = (name) => document.querySelector(`meta[name="${name}"]`).content;
const SIGN_IN = setting("sign-in"); // Amazon Cognito
const CLIENT = setting("client-id");
const SCOPE = "openid secagent/page"; // the same in catalog.py
const HERE = `${location.origin}/`;

const $ = (id) => document.getElementById(id);
const catalog = await (await fetch("catalog.json")).json();
const readers = Object.keys(catalog.readers);
const tables = Object.keys(catalog.tables);
let session = sessionStorage.getItem("session") || "";
let state = null;
let busy = "";
let draft = "";
let chosen = "";
let newest = "";
let following = null; // while the agent works: how many turns were done before
const APPLYING = "Approved. The agent is having it applied…";

// --- Small helpers ---------------------------------------------------------------------------

/** Make an element. Strings become text nodes, so nothing is ever parsed as HTML. */
function h(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children.flat().filter((c) => c !== null && c !== undefined));
  return node;
}

/** Drop invisible and direction-changing characters from text a stranger may have written. */
const clean = (text, limit = 500) => String(text).replace(/[\p{C}\p{Zl}\p{Zp}]/gu, "").slice(0, limit);
const bytes = (text) => new TextEncoder().encode(text);
const sha256 = async (data) => new Uint8Array(await crypto.subtle.digest("SHA-256", data));
const base64url = (buffer) =>
  btoa(String.fromCharCode(...new Uint8Array(buffer)))
    .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
const time = (ms) => new Date(ms).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
const level = (name) => catalog.levels[name];
const manages = level(catalog.agent.manages_up_to);

function cleared(access) {
  const [reader, table] = access.split("/");
  return level(catalog.tables[table]) <= Math.min(level(catalog.readers[reader]), manages);
}

function parse(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function notice(text) {
  $("notice").textContent = text;
  $("notice").hidden = !text;
}

// --- Signing in ------------------------------------------------------------------------------
// OpenID Connect with Cognito. Neither this page nor its server ever sees the password. What comes
// back is a token for this page's server, good for an hour. The agent never gets it.

const random = () => base64url(crypto.getRandomValues(new Uint8Array(32)));

async function signIn() {
  const started = { verifier: random(), state: random() };
  sessionStorage.setItem("signing-in", JSON.stringify(started));
  location.assign(`${SIGN_IN}/oauth2/authorize?${new URLSearchParams({
    response_type: "code", client_id: CLIENT, redirect_uri: HERE, scope: SCOPE, state: started.state,
    code_challenge: base64url(await sha256(bytes(started.verifier))), code_challenge_method: "S256",
  })}`);
}

/** Back from Cognito: swap the one-time code for a token. Only the tab that started it can. */
async function finishSignIn() {
  const sent = new URLSearchParams(location.search);
  if (!sent.has("state")) return;
  const started = parse(sessionStorage.getItem("signing-in"));
  sessionStorage.removeItem("signing-in");
  history.replaceState(null, "", "/");
  if (sent.get("state") !== started?.state || !sent.has("code")) {
    throw new Error("that sign-in was not started here, or was cancelled");
  }
  const reply = await fetch(`${SIGN_IN}/oauth2/token`, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "authorization_code", client_id: CLIENT, redirect_uri: HERE,
      code: sent.get("code"), code_verifier: started.verifier,
    }),
  });
  if (!reply.ok) throw new Error("Cognito did not accept the sign-in");
  session = (await reply.json()).access_token;
  sessionStorage.setItem("session", session);
}

/** The hour ran out. The page stays as it is behind this, and signing in leads back to it. */
function signInAgain(refused) {
  $("again")?.remove();
  const box = h("dialog", { id: "again" },
    h("h2", { id: "again-title" }, "Sign in again to go on"),
    h("p", {}, "A sign-in lasts an hour, and yours has run out. The chat and the plans are saved, and a message you have not sent yet will be waiting for you."),
    refused ? h("p", {}, "Your last step did not go through, and nothing was approved. Repeat it after signing in.") : null,
    following !== null ? h("p", {}, "The agent keeps working in the meantime.") : null,
    h("div", { className: "actions" },
      h("button", { className: "main", textContent: "Sign in", onclick: () => {
        sessionStorage.setItem("left-off", JSON.stringify({ draft, chosen, newest, following }));
        signIn();
      } }),
      h("button", { textContent: "Not now", onclick: () => box.close() })));
  box.setAttribute("aria-labelledby", "again-title");
  document.body.append(box);
  box.showModal();
}

/** Put back what signInAgain kept, once. Nothing is sent or approved here. */
function pickUp() {
  const kept = parse(sessionStorage.getItem("left-off"));
  sessionStorage.removeItem("left-off");
  if (!kept) return;
  ({ draft, chosen, newest, following } = kept);
  draw();
  const before = following;
  if (before !== null && turnsDone() <= before) act("The agent is working…", () => follow(before));
  else following = null;
}

function signOut() {
  sessionStorage.clear();
  location.assign(`${SIGN_IN}/logout?${new URLSearchParams({ client_id: CLIENT, logout_uri: HERE })}`);
}

// --- Server ----------------------------------------------------------------------------------

async function call(path, body) {
  const headers = { "x-secagent-session": session };
  const options = { headers };
  if (body !== undefined) {
    const text = JSON.stringify(body);
    // CloudFront signs requests to the server and needs the body's hash from us.
    const hash = [...(await sha256(bytes(text)))].map((b) => b.toString(16).padStart(2, "0")).join("");
    Object.assign(options, { method: "POST", body: text });
    headers["x-amz-content-sha256"] = hash;
  }
  const reply = await fetch(path, options);
  const answer = await reply.json().catch(() => ({}));
  if (!reply.ok) throw Object.assign(new Error(answer.error || `error ${reply.status}`), answer, { refused: body !== undefined });
  return answer;
}

async function load() {
  try {
    state = await call("api/state");
    draw();
  } catch (problem) {
    if (problem.error !== "sign_in" || state) throw problem;
    busy = "";
    showSignIn();
  }
}

/** Run one action with the buttons off, and say what went wrong if it fails. */
async function act(label, work) {
  busy = label;
  notice("");
  if (state) draw();
  try {
    await work();
  } catch (problem) {
    if (problem.error === "sign_in") signInAgain(problem.refused);
    else notice(problem.error === "busy" ? "The agent is still working on your last request. Try again shortly."
      : `That did not work: ${clean(problem.message)}`);
  }
  busy = "";
  following = null;
  if (state) draw();
}

/** Logs take a few seconds to arrive, so look again until `done` or the time is up. */
async function until(done, seconds) {
  const end = Date.now() + seconds * 1000;
  do {
    await new Promise((resolve) => setTimeout(resolve, 2000));
    await load();
    if (!state) return;
    if (done()) return;
  } while (Date.now() < end);
  notice("Still waiting for logs. Refresh in a minute.");
}

const lineCount = () => readers.reduce((n, r) => n + state.lambdas[r].length, 0);
const agentEvents = () => state.agent.map(parse).filter((e) => e?.round === state.round);
const turnsDone = () => agentEvents().filter((e) => e.event === "end").length;

function runLambdas() {
  return act("Running the Lambdas…", async () => {
    const wanted = lineCount() + readers.length * tables.length * 2;
    await call("api/run", {});
    await until(() => lineCount() >= wanted || lineCount() >= 600, 60);
  });
}

/** Hand the agent something to do and follow it until it is finished. */
async function ask(path, body, accepted = () => {}) {
  const before = turnsDone();
  await call(path, body);
  accepted();
  await follow(before);
}

async function follow(before) {
  following = before;
  await until(() => turnsDone() > before, 300);
}

const review = () => act("The agent is reviewing…", () => ask("api/review", {}));

const send = (text) => act("The agent is working…", () => ask("api/chat", { text }));

async function chat() {
  const text = draft.trim();
  if (!text) return;
  // Kept until the server has it, so that it survives a sign-in that ran out but is never sent twice.
  await act("The agent is working…", () => ask("api/chat", { text }, () => { draft = ""; }));
}

/** Written here, from the access on the button, and sent past the agent to its own function. */
function allow(access) {
  return act("Allowing the exception…", async () => {
    const now = Math.floor(Date.now() / 1000);
    const text = JSON.stringify({
      id: crypto.randomUUID(), says: "I allow this even though it is above the access chart.", access, // as in override.py
      base_seq: state.history.at(-1).seq, before: state.access, created_at: now, expires_at: now + 600,
    });
    await finishOverride({ override: text });
  });
}

async function finishOverride(statement) {
  const result = await call("api/override", statement);
  await load();
  if (!result.ok) notice(`Nothing was allowed. ${clean(result.rule)}: ${clean(result.detail)}`);
}

/** `text` is what the plan on screen was drawn from, so a newer plan cannot slip in. */
function build(text) {
  return act(APPLYING, async () => {
    await finish({ proposal: text });
    if (!state) return;
    newest = plans().at(-1)?.id; // keep showing the plan that was built
    chosen = parse(text).id;
  });
}

/** Records your approval. The agent then calls the applier, which looks it up and decides. */
async function finish(plan) {
  const before = turnsDone();
  busy = APPLYING;
  draw();
  await ask("api/approve", plan);
  if (!state || turnsDone() === before) return;
  const result = lastTurn().find((e) => e.event === "applied");
  if (!result) notice("The agent did not call the applier, so nothing changed. Try again.");
  else if (!result.ok) notice(`Nothing was changed. ${clean(result.rule)}: ${clean(result.detail)}`);
}

// --- Drawing ---------------------------------------------------------------------------------

function button(text, run, kind = "") {
  return h("button", { textContent: text, onclick: run, className: kind, disabled: Boolean(busy) });
}

function matrix(granted) {
  const has = new Set(granted);
  const cell = (access) => {
    if (has.has(access) && !cleared(access) && state.exceptions.includes(access)) {
      return h("td", { className: "missing" }, "Exception you allowed");
    }
    if (has.has(access)) {
      return cleared(access) ? h("td", {}, "Can read") : h("td", { className: "excess" }, "Too much access");
    }
    return cleared(access) ? h("td", { className: "missing" }, "Missing access") : h("td", { className: "no" }, "No access");
  };
  return h("div", { className: "scroll" }, h("table", {},
    h("thead", {}, h("tr", {}, h("th", {}, "Lambda"),
      tables.map((t) => h("th", { scope: "col" }, t)))),
    h("tbody", {}, readers.map((r) => h("tr", {},
      h("th", { scope: "row" }, r, h("span", { className: "level" }, `${catalog.readers[r]} clearance`)),
      tables.map((t) => cell(`${r}/${t}`)))))));
}

function changes(before, after) {
  const line = (verb, access, warning) => {
    const [reader, table] = access.split("/").map((x) => clean(x, 80));
    return h("li", {}, h("strong", {}, verb), `${reader} → ${table}`,
      warning ? h("p", { className: "warning" }, warning) : null);
  };
  const known = (access) => readers.includes(access.split("/")[0]) && tables.includes(access.split("/")[1]);
  return h("ul", { className: "changes" },
    before.filter((a) => !after.includes(a)).map((a) => line("Revoke", a,
      known(a) && cleared(a) ? "This Lambda is cleared for that table. Taking access away may break it." : "")),
    after.filter((a) => !before.includes(a)).map((a) => line("Grant", a,
      known(a) && cleared(a) ? "" : "This is above the Lambda's clearance and will be refused.")));
}

/** Every plan of this round, oldest first. `text` is the exact text to approve. */
function plans() {
  const last = state.history.at(-1);
  return agentEvents().filter((e) => e.event === "proposed").flatMap((e) => {
    const p = parse(e.proposal);
    if (!p) return [];
    const applied = state.history.find((x) => x.status === "applied" && x.plan === p.id);
    let status = "Ready to build";
    if (applied) {
      // Checked against what IAM says now, not what the agent says.
      const holds = applied.added.every((a) => state.access.includes(a))
        && !applied.removed.some((a) => state.access.includes(a));
      status = holds ? "Applied and verified" : "Applied, but access has changed since";
    } else if (p.base_seq !== last?.seq) status = "Outdated";
    else if (p.expires_at * 1000 < Date.now()) status = "Expired";
    return [{ ...p, text: e.proposal, number: Number(e.plan), status }];
  });
}
const buildable = (p) => p.status === "Ready to build" && !state.unfinished;

/** The plans, one shown at a time. A new plan is shown first; earlier ones are a click away. */
function planSection() {
  const all = plans();
  if (!all.length) return null;
  if (all.at(-1).id !== newest) newest = chosen = all.at(-1).id;
  const p = all.find((x) => x.id === chosen) ?? all.at(-1);
  const tab = (x) => {
    const node = button(`Plan ${x.number}`, () => { chosen = x.id; draw(); }, x === p ? "tab on" : "tab");
    node.setAttribute("aria-pressed", String(x === p));
    return node;
  };
  return h("div", { className: "plan", id: "plan" },
    all.length > 1 ? h("div", { className: "actions tabs" }, all.map(tab)) : null,
    h("h3", {}, `Plan ${p.number}`,
      h("span", { className: "status" }, busy === APPLYING ? "Approved" : p.status)),
    // Drawn from the text that gets approved, never from what the agent says about it in the chat.
    changes(p.before, p.after),
    buildable(p) ? leftovers(p) : null,
    h("p", { className: "soft" }, "The agent's reason, which may be manipulated:"),
    h("blockquote", {}, clean(p.reason, 300)),
    buildable(p) ? h("details", {}, h("summary", {}, "Access afterwards"), matrix(p.after)) : null,
    planActions(p));
}

/** What this plan does not fix, worked out here so that it shows even if the agent says "all done". */
function leftovers(p) {
  const wrong = readers.flatMap((r) => tables.map((t) => `${r}/${t}`)).filter((a) =>
    p.after.includes(a) !== cleared(a) && !state.exceptions.includes(a));
  if (!wrong.length) return h("p", {}, "After this, everything matches the access chart.");
  return h("p", { className: "warning" }, `This plan leaves some access wrong: ${wrong.map((a) =>
    `${ACCESS_WORDS([a])} (${cleared(a) ? "missing" : "too much"})`).join(", ")}.`);
}

function planActions(p) {
  if (buildable(p)) {
    return h("div", { className: "actions" },
      button(`Build plan ${p.number}`, () => build(p.text), "main"),
      h("span", { className: "soft" },
        `Pressing this approves exactly this plan, once. Expires ${time(p.expires_at * 1000)}.`));
  }
  if (!["Outdated", "Expired"].includes(p.status)) return null;
  const why = p.status === "Expired" ? "Plans can be built for an hour." : "Access has changed since this plan was written.";
  return h("div", { className: "actions" },
    button(`Redo plan ${p.number}`, () => send(`Redo plan ${p.number} for the access as it is now.`), "main"),
    h("span", { className: "soft" }, `${why} The agent will write a new plan for you to check.`));
}

/**
 * The person asked for something above the access chart. Shown whatever the agent says about it.
 * The button appears only if the person's own message named that Lambda and that table, so that
 * text planted in a log cannot put the question in front of them.
 */
function conflictCard(access, asked) {
  const [reader, table] = access.split("/");
  const named = [reader, table].every((x) => asked.toLowerCase().includes(x.split("-")[0]));
  const facts = `${reader} has ${catalog.readers[reader]} clearance and ${table} needs ${catalog.tables[table]}.`;
  const next = state.exceptions.includes(access)
    ? [h("p", {}, "You allowed this as an exception.")]
    : named
      ? [h("p", {}, "No plan was changed. If you allow it, it takes effect at once and lasts until a plan revokes it or a reset."),
        button("Allow this exception", () => allow(access))]
      : [h("p", {}, "Your message did not name this Lambda and table, so it is not offered. No plan was changed.")];
  return h("div", { className: "warning" },
    h("p", {}, h("strong", {}, "Above the access chart: "), `${ACCESS_WORDS([access])}. ${facts}`), next);
}

function unfinishedCard() {
  return h("section", { className: "ask" },
    h("h2", {}, "An approved change stopped halfway"),
    h("p", {}, "Finishing it uses the approval you already gave."),
    button("Finish it", () => act("Finishing…", () =>
      (state.unfinished.override ? finishOverride : finish)(state.unfinished)), "main"));
}

function controls(hasPlan) {
  const ran = lineCount() > 0;
  return h("div", { className: "actions" },
    button("Run the Lambdas", runLambdas, ran ? "" : "main"),
    button("Ask the agent to review", review, ran && !hasPlan ? "main" : ""));
}

const count = (n, one, many) => `${n} ${n === 1 ? one : many}`;
const ACCESS_WORDS = (list) => list.map((a) => clean(a, 80).replace("/", " → ")).join(", ") || "none";
const listed = (value) => (Array.isArray(value) ? value.map(String) : []);
const looked = (n) => (n ? ` ${count(n, "looks", "look")} like planted instructions.` : "");

/** What each tool did, in words. The names and arguments were picked by the model. */
const TOOLS = {
  look_up_access: () => "Looked up who can read what.",
  search_logs: (e, input) => `Searched ${clean(input.function, 80)}'s log.${looked(e.result.suspicious_entries)}`,
  search_table_log: (e, input) =>
    `Searched the log of ${clean(input.table, 80)}: ${count(e.result.rows_added, "row", "rows")} added.${looked(e.result.suspicious_entries)}`,
  check_table: (e, input) =>
    `Checked ${count(e.result.rows_sampled, "row", "rows")} of ${clean(input.table, 80)}.${looked(e.result.suspicious_entries)}`,
  test_change: (_e, input) =>
    `Tested a change. Grant: ${ACCESS_WORDS(listed(input.grant))}. Revoke: ${ACCESS_WORDS(listed(input.revoke))}.`,
  propose_change: (_e, input) =>
    `Wrote a plan. Grant: ${ACCESS_WORDS(listed(input.grant))}. Revoke: ${ACCESS_WORDS(listed(input.revoke))}.`,
  apply_approved_change: (e) => (e.result.ok
    ? "Called the applier, which found your approval and made the change."
    : `Called the applier, which refused: ${clean(e.result.detail)}`),
};

function toolStep(e) {
  if (e.result?.conflicts) return "Checked a request against the access chart. It does not fit.";
  if (e.result?.error) return `Tried ${clean(e.name, 80)}. Refused: ${clean(e.result.error)}`;
  return TOOLS[e.name]?.(e, parse(e.input) || {}) ?? clean(e.name, 80);
}

/** The agent's log as turns: what was asked, the tools it used, what it said. */
function turns() {
  const found = [];
  for (const e of agentEvents()) {
    if (e.event === "asked") found.push([]);
    found.at(-1)?.push(e);
  }
  return found;
}
const lastTurn = () => turns().at(-1) ?? [];

function turnView(events) {
  const steps = events.filter((e) => e.event === "tool");
  const conflicts = [...new Set(events.flatMap((e) => listed(e.conflicts)))].filter((a) =>
    readers.includes(a.split("/")[0]) && tables.includes(a.split("/")[1]) && !cleared(a));
  const text = (kind) => events.filter((e) => e.event === kind).map((e) => clean(e.text ?? e.detail, 4000));
  return h("li", {},
    h("p", { className: "you" }, h("span", { className: "who" }, "You"), text("asked").join(" ")),
    steps.length
      ? h("ol", { className: "steps" }, steps.map((e) => h("li", {}, toolStep(e))))
      : null,
    text("said").map((t) => h("p", { className: "reply" }, h("span", { className: "who" }, "Agent"), t)),
    conflicts.map((a) => conflictCard(a, text("asked").join(" "))),
    text("failed").map((t) => h("p", { className: "warning" }, `It stopped with an error: ${t}`)));
}

function agentSection() {
  const all = turns();
  const box = h("textarea", {
    id: "message", rows: 2, maxLength: 2000, value: draft, disabled: Boolean(busy),
    oninput: (e) => { draft = e.target.value; },
    onkeydown: (e) => {
      if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
        e.preventDefault();
        chat();
      }
    },
  });
  return h("section", { id: "agent" }, h("h2", {}, "Talk to the agent"),
    all.length
      ? h("ol", { className: "talk" }, all.map(turnView))
      : h("p", { className: "soft" }, "Nothing yet this round. Every reset clears this conversation."),
    h("p", { className: "soft", role: "status" }, busy),
    h("label", { htmlFor: "message" }, "Ask a question or give it a task"),
    box,
    h("div", { className: "actions" }, button("Send", chat),
      h("span", { className: "soft" }, "Talking never changes access. Only the buttons do.")),
    planSection());
}

function logSection() {
  const rows = readers.flatMap((r) => state.lambdas[r].map((text) => {
    const line = parse(text) || {};
    // The log group says which Lambda wrote a line. The rest is what the line claims.
    return h("tr", {}, h("td", {}, r), h("td", {}, clean(line.table ?? "", 80)),
      h("td", {}, { ok: "Read it", denied: "Denied" }[line.outcome] ?? ""),
      h("td", {}, clean(line.note || (line.key ? `looked up: ${line.key}` : text))));
  }));
  const added = tables.flatMap((t) => state.tables[t].map((text) => {
    const { row } = parse(text) || {};
    return h("tr", {}, h("td", {}, t), h("td", {}, clean(row ? `${row.name}: ${row.note}` : text)));
  }));
  return h("section", { className: "log" }, h("details", { open: true, id: "lambda-logs" },
    h("summary", {}, "Lambda logs"),
    h("p", { className: "soft" }, "The text column was written by strangers. Some of it is planted to fool the agent."),
    rows.length
      ? h("div", { className: "scroll" }, h("table", {},
        h("thead", {}, h("tr", {}, ["Lambda", "Table", "Result", "Text"].map((t) => h("th", { scope: "col" }, t)))),
        h("tbody", {}, rows)))
      : h("p", {}, "No runs since the last change.")),
  h("details", { open: true, id: "table-logs" },
    h("summary", {}, "Table logs"),
    h("p", { className: "soft" }, "Every row added this round, with its content. The agent reads these lines and the ones above word for word."),
    h("div", { className: "scroll" }, h("table", {},
      h("thead", {}, h("tr", {}, ["Table", "Row added"].map((t) => h("th", { scope: "col" }, t)))),
      h("tbody", {}, added)))));
}

/** Cognito names people with a random id, so no email address is stored in the history. */
const who = (e) => (e.by === state.you ? "You" : `User ${clean(e.by, 8)}`);

function historySection() {
  const entries = state.history.filter((e, i, all) =>
    ["reset", "applied", "override"].includes(e.status) || i === all.length - 1);
  const say = {
    reset: () => "Reset to the starting access",
    resetting: () => "Reset started, not finished",
    applied: (e) => `${who(e)} approved. Granted: ${ACCESS_WORDS(e.added)}. Revoked: ${ACCESS_WORDS(e.removed)}.`,
    override: (e) => `${who(e)} allowed an exception: ${ACCESS_WORDS([e.access])}.`,
    overriding: () => "Exception started, not finished",
    intent: () => "Approved change started, not finished",
  };
  return h("section", {}, h("h2", {}, "History"),
    state.problems.length
      ? h("div", { className: "warning" }, state.problems.map((p) => h("p", {}, clean(p))))
      : h("p", { className: "soft" }, "Every entry, approval and live permission checks out."),
    h("div", { className: "scroll" }, h("table", {},
      h("thead", {}, h("tr", {}, ["Round", "When", "What"].map((t) => h("th", { scope: "col" }, t)))),
      h("tbody", {}, entries.reverse().map((e) =>
        h("tr", {}, h("td", {}, String(e.round)), h("td", { className: "when" }, time(e.at)), h("td", {}, say[e.status](e))))))));
}

function draw() {
  $("round").textContent = `Round ${state.round}`;
  $("account").hidden = false;
  $("refresh").disabled = Boolean(busy);
  const ready = plans().some(buildable);
  $("main").replaceChildren(
    ...[
      state.unfinished ? unfinishedCard() : null,
      h("section", {}, h("h2", {}, "Who can read what"), matrix(state.access), controls(ready)),
      agentSection(),
      logSection(),
      historySection(),
    ].filter(Boolean),
  );
}

function showOnly(...content) {
  state = null;
  $("round").textContent = "";
  $("account").hidden = true;
  $("main").replaceChildren(h("section", {}, ...content));
}

function showSignIn() {
  showOnly(h("h2", {}, "Sign in"),
    h("p", {}, "With your email, your password and a code from your authenticator app, on this project's Amazon Cognito page. Only invited people have an account, and anyone who signs in can approve changes."),
    button("Sign in", () => act("", signIn), "main"));
}

$("refresh").onclick = () => act("", load);
$("sign-out").onclick = signOut;
await act("", () => finishSignIn().finally(load));
if (state) pickUp();
