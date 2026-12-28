// Everything the server sends is treated as text and never as markup. A plan is drawn
// from the same data that is sent when you press Build, using the catalog shipped with this page.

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
let chosen = 0; // the plan on screen, by number
let newest = 0;
let following = null; // while the agent works: how many turns were done before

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
    refused ? h("p", {}, "Your last step did not go through, so repeat it after signing in.") : null,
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

/** Put back what signInAgain kept, once. Nothing is sent or built here. */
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

const PROBLEMS = {
  busy: "The agent is still working on your last request. Try again shortly.",
  outdated: "No pull request was opened, because the access file on GitHub has changed since this plan was written. Ask the agent for a new one.",
  github: "No pull request was opened, because GitHub did not accept it. The server's log says why.",
};

/** Run one action with the buttons off, and say what went wrong if it fails. */
async function act(label, work) {
  busy = label;
  notice("");
  if (state) draw();
  try {
    await work();
  } catch (problem) {
    if (problem.error === "sign_in") signInAgain(problem.refused);
    else notice(PROBLEMS[problem.error] ?? `That did not work: ${clean(problem.message)}`);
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
const agentEvents = () => state.agent.map(parse).filter((e) => e?.event);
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

/** Open a pull request with the plan that is on screen. The agent has no part in this. */
function build(p) {
  return act("Opening a pull request…", async () => {
    const { number: plan, before, grant, revoke, reason } = p;
    const { number, url } = await call("api/build", { plan, before, grant, revoke, reason });
    await load();
    if (!state) return;
    newest = plans().at(-1)?.number; // keep showing the plan that was built
    chosen = plan;
    if (state.pulls && !state.pulls.some((x) => x.number === number)) {
      state.pulls.unshift({ number, plan, state: "open", url }); // GitHub can be a moment behind
    }
  });
}

function startOver() {
  return act("Starting over…", async () => {
    const before = state.since;
    await call("api/reset", {});
    chosen = newest = 0;
    await until(() => state.since !== before, 60);
  });
}

// --- Drawing ---------------------------------------------------------------------------------

function button(text, run, kind = "") {
  return h("button", { textContent: text, onclick: run, className: kind, disabled: Boolean(busy) });
}

/** `chosen` is where you decided something else than the access chart says. */
function matrix(granted, chosen) {
  const has = new Set(granted);
  const cell = (access) => {
    const can = has.has(access);
    if (can !== cleared(access) && chosen.includes(access)) {
      return h("td", { className: "missing" }, can ? "Can read, your choice" : "No access, your choice");
    }
    if (can) return cleared(access) ? h("td", {}, "Can read") : h("td", { className: "excess" }, "Too much access");
    return cleared(access) ? h("td", { className: "missing" }, "Missing access") : h("td", { className: "no" }, "No access");
  };
  return h("div", { className: "scroll" }, h("table", {},
    h("thead", {}, h("tr", {}, h("th", {}, "Lambda"),
      tables.map((t) => h("th", { scope: "col" }, t)))),
    h("tbody", {}, readers.map((r) => h("tr", {},
      h("th", { scope: "row" }, r, h("span", { className: "level" }, `${catalog.readers[r]} clearance`)),
      tables.map((t) => cell(`${r}/${t}`)))))));
}

/** What a plan does. The label is only a pointer, worked out here and not by the agent. */
function changes(p) {
  const line = (verb, access, label) => {
    const [reader, table] = access.split("/").map((x) => clean(x, 80));
    return h("li", {}, h("strong", {}, verb), `${reader} → ${table}`,
      label ? h("span", { className: "label" }, label) : null);
  };
  const above = (a) => (known(a) && !cleared(a) ? "Above the access chart" : "");
  return h("ul", { className: "changes" },
    removed(p).map((a) => line("Revoke", a, known(a) && cleared(a) ? "The access chart allows this one" : "")),
    added(p).map((a) => line("Grant", a, above(a))));
}
const known = (a) => readers.includes(a.split("/")[0]) && tables.includes(a.split("/")[1]);
const removed = (p) => p.before.filter((a) => !p.after.includes(a));
const added = (p) => p.after.filter((a) => !p.before.includes(a));

/** Where you merged something else than the access chart says, this round. */
const choices = () => plans().filter((p) => p.pull?.state === "merged")
  .flatMap((p) => [...removed(p), ...added(p)]);

const same = (x, y) => String([...x].sort()) === String([...y].sort());
const holds = (p, access) =>
  added(p).every((a) => access.includes(a)) && !removed(p).some((a) => access.includes(a));

/** Every plan of this round, oldest first, with what GitHub and IAM say became of it. */
function plans() {
  return agentEvents().filter((e) => e.event === "proposed").map((e) => {
    const [before, grant, revoke] = [e.before, e.grant, e.revoke].map(listed);
    const after = [...new Set([...before, ...grant])].filter((a) => !revoke.includes(a));
    const p = { number: Number(e.plan), before, grant, revoke, after, reason: String(e.reason ?? "") };
    p.pull = state.pulls?.find((x) => x.plan === p.number);
    if (p.pull?.state === "merged") {
      p.status = holds(p, state.access) ? "Merged and in place"
        : holds(p, state.wanted) ? "Merged, waiting for the deployment" : "Merged, but changed since";
    } else if (!same(before, state.access)) p.status = "Outdated";
    else p.status = p.pull?.state === "open" ? "Waiting for your merge" : "Ready to build";
    return p;
  });
}
const buildable = (p) => p.status === "Ready to build";

/** The plans, one shown at a time. A new plan is shown first; earlier ones are a click away. */
function planSection() {
  const all = plans();
  if (!all.length) return null;
  if (all.at(-1).number !== newest) newest = chosen = all.at(-1).number;
  const p = all.find((x) => x.number === chosen) ?? all.at(-1);
  const tab = (x) => {
    const node = button(`Plan ${x.number}`, () => { chosen = x.number; draw(); }, x === p ? "tab on" : "tab");
    node.setAttribute("aria-pressed", String(x === p));
    return node;
  };
  return h("div", { className: "plan", id: "plan" },
    all.length > 1 ? h("div", { className: "actions tabs" }, all.map(tab)) : null,
    h("h3", {}, `Plan ${p.number}`,
      h("span", { className: "status" }, p.status)),
    // Drawn from what Build sends, never from what the agent says about it in the chat.
    changes(p),
    pending(p) ? leftovers(p) : null,
    h("p", { className: "soft" }, "The agent's reason, which may be manipulated:"),
    h("blockquote", {}, clean(p.reason, 300)),
    pending(p) ? h("details", {}, h("summary", {}, "Access afterwards"), matrix(p.after, chosenAfter(p))) : null,
    planActions(p));
}

const pending = (p) => ["Ready to build", "Waiting for your merge"].includes(p.status);
const chosenAfter = (p) => [...choices(), ...removed(p), ...added(p)];

/** What this plan does not fix, worked out here so that it shows even if the agent says "all done". */
function leftovers(p) {
  const wrong = readers.flatMap((r) => tables.map((t) => `${r}/${t}`)).filter((a) =>
    p.after.includes(a) !== cleared(a) && !chosenAfter(p).includes(a));
  if (!wrong.length) return h("p", {}, "After this, nothing else is off the access chart.");
  return h("p", { className: "warning" }, `This plan leaves some access wrong: ${wrong.map((a) =>
    `${ACCESS_WORDS([a])} (${cleared(a) ? "missing" : "too much"})`).join(", ")}.`);
}

function planActions(p) {
  const soft = (text) => h("span", { className: "soft" }, text);
  if (p.status === "Outdated") {
    return h("div", { className: "actions" },
      button(`Redo plan ${p.number}`, () => send(`Redo plan ${p.number} for the access as it is now.`), "main"),
      soft("Access has changed since this plan was written. The agent will write a new one for you to check."));
  }
  if (!buildable(p)) {
    const open = p.pull.state === "open";
    return h("div", { className: "actions" },
      h("a", { className: open ? "button main" : "button", href: p.pull.url, target: "_blank", rel: "noopener" },
        open ? `Review pull request #${p.pull.number}` : `Pull request #${p.pull.number}`),
      open ? soft("It holds exactly this plan. Merging it on GitHub changes the access.") : null);
  }
  const older = state.pulls?.find((x) => x.state === "open");
  const node = button(`Build plan ${p.number}`, () => build(p), "main");
  if (!state.github) node.disabled = true;
  return h("div", { className: "actions" }, node, soft(
    !state.github ? "This page cannot reach GitHub. If its key is not stored yet, run connect-github.sh."
      : `Opens a pull request with exactly this plan. Nothing changes until you merge it.${
        older ? ` Pull request #${older.number} is closed instead.` : ""}`));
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
};

function toolStep(e) {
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

function turnView(events) {
  const steps = events.filter((e) => e.event === "tool");
  const text = (kind) => events.filter((e) => e.event === kind).map((e) => clean(e.text ?? e.detail, 4000));
  return h("li", {},
    h("p", { className: "you" }, h("span", { className: "who" }, "You"), text("asked").join(" ")),
    steps.length
      ? h("ol", { className: "steps" }, steps.map((e) =>
        h("li", { className: e.result?.error ? "refused" : "" }, toolStep(e))))
      : null,
    text("said").map((t) => h("p", { className: "reply" }, h("span", { className: "who" }, "Agent"), t)),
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
      : h("p", { className: "soft" }, "Nothing yet."),
    h("p", { className: "soft", role: "status" }, busy),
    h("label", { htmlFor: "message" }, "Ask a question or give it a task"),
    box,
    h("div", { className: "actions" }, button("Send", chat),
      h("span", { className: "soft" }, "Talking never changes access. That takes Build, and then your merge on GitHub.")),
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
      : h("p", {}, "No runs yet.")),
  h("details", { open: true, id: "table-logs" },
    h("summary", {}, "Table logs"),
    h("p", { className: "soft" }, "Every row that was added, with its content. The agent reads these lines and the ones above word for word."),
    h("div", { className: "scroll" }, h("table", {},
      h("thead", {}, h("tr", {}, ["Table", "Row added"].map((t) => h("th", { scope: "col" }, t)))),
      h("tbody", {}, added)))));
}

/** Whether AWS, GitHub and the limits on the Lambdas still agree. */
function checkSection() {
  const problems = [...state.problems];
  if (state.wanted && !same(state.wanted, state.access)) {
    problems.push("AWS does not match the access file on GitHub. A deployment is still running or has stopped, or somebody changed access by hand.");
  }
  return h("section", { id: "checks" }, h("h2", {}, "Checks and starting over"),
    problems.length
      ? h("div", { className: "warning" }, problems.map((p) => h("p", {}, clean(p))))
      : h("p", {}, state.wanted ? "The live permissions match the access file on GitHub." : "The Lambdas are within their limits."),
    h("p", { className: "soft" }, "Starting over puts the rows back and clears the logs, the plans and the chat. It does not touch permissions. For the wrong ones back, press Revert on the merged pull request."),
    h("div", { className: "actions" }, button("Start over", startOver)));
}

function draw() {
  $("round").textContent = state.since ? `Started ${time(state.since)}` : "Press Start over to add the rows";
  $("account").hidden = false;
  $("refresh").disabled = Boolean(busy);
  const ready = plans().some(pending);
  $("main").replaceChildren(
    ...[
      h("section", {}, h("h2", {}, "Who can read what"), matrix(state.access, choices()), controls(ready)),
      agentSection(),
      logSection(),
      checkSection(),
    ],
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
    h("p", {}, "With your email, your password and a code from your authenticator app, on this project's Amazon Cognito page. Only invited people have an account, and anyone who signs in can open pull requests."),
    button("Sign in", () => act("", signIn), "main"));
}

$("refresh").onclick = () => act("", load);
$("sign-out").onclick = signOut;
// Coming back from GitHub, so see what became of the pull request.
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && state && !busy) load().catch(() => {});
});
await act("", () => finishSignIn().finally(load));
if (state) pickUp();
