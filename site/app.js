// Everything the server sends is treated as text and never as markup. A plan is drawn
// from the same data that is sent when you press Build, using the catalog shipped with this page.

const setting = (name) => document.querySelector(`meta[name="${name}"]`).content;
const SIGN_IN = setting("sign-in"); // Amazon Cognito
const CLIENT = setting("client-id");
const SCOPE = "openid iamsmith/page"; // the same in catalog.py
const HERE = `${location.origin}/`;

const $ = (id) => document.getElementById(id);
const catalog = await (await fetch("catalog.json")).json();
const { readers, tables } = catalog;
let session = sessionStorage.getItem("session") || "";
let state = null;
let busy = "";
let draft = "";
let chosen = 0; // the plan on screen, by number
let newest = 0;
const openLogs = new Set(); // which table logs are unfolded
let following = null; // while the agent works: how many turns were done before
let failuresFrom = null; // show why it stopped only for turns after this many done ones

// --- Small helpers ---------------------------------------------------------------------------

/** Make an element. Strings become text nodes, so nothing is ever parsed as HTML. */
function h(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children.flat().filter((c) => c !== null && c !== undefined));
  return node;
}

/** Drop invisible and direction-changing characters from text a stranger may have written. */
const clean = (text, limit = 500) => String(text).replace(/[\p{C}\p{Zl}\p{Zp}]/gu, "").slice(0, limit);
/** What the agent said, line by line. It was asked for plain text, but models like to mark it up. */
const plain = (text) => String(text).slice(0, 4000).split("\n")
  .map((line) => clean(line, 4000).replace(/\*\*|`/g, "").replace(/^\s*[*-]\s+/, "• ").replace(/^#+\s+/, "").trimEnd())
  .join("\n").replace(/\n{3,}/g, "\n\n").trim();
const bytes = (text) => new TextEncoder().encode(text);
const sha256 = async (data) => new Uint8Array(await crypto.subtle.digest("SHA-256", data));
const base64url = (buffer) =>
  btoa(String.fromCharCode(...new Uint8Array(buffer)))
    .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
const time = (ms) => new Date(ms).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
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
  else {
    failuresFrom = before; // it finished while you were signing in
    following = null;
    draw();
  }
}

function signOut() {
  sessionStorage.clear();
  location.assign(`${SIGN_IN}/logout?${new URLSearchParams({ client_id: CLIENT, logout_uri: HERE })}`);
}

// --- Server ----------------------------------------------------------------------------------

async function call(path, body) {
  const headers = { "x-iamsmith-session": session };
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
  wrong_repository: "No pull request was opened, because the repository in this plan is not the one that manages these. Press Check now, then ask the agent for a new plan.",
  github: "No pull request was opened, because GitHub did not accept it. The server's log says why.",
};

/** Run one action with the buttons off, and say what went wrong if it fails. */
async function act(label, work) {
  busy = label;
  failuresFrom = null;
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
async function until(done, seconds, late = "Still waiting for logs. Refresh in a minute.") {
  const end = Date.now() + seconds * 1000;
  do {
    await new Promise((resolve) => setTimeout(resolve, 2000));
    try {
      await load();
    } catch (problem) {
      if (problem.error === "sign_in") throw problem;
      continue; // one slow answer is no reason to stop looking
    }
    if (!state) return;
    if (done()) return;
  } while (Date.now() < end);
  notice(late);
}

const realLines = () => tables.reduce((n, t) => n + state.tables[t].filter((x) => !x.made_up).length, 0);
const full = () => tables.every((t) => state.tables[t].length >= 200); // the server sends no more
const agentEvents = () => state.agent.map(parse).filter((e) => e?.event);
const turnsDone = () => agentEvents().filter((e) => e.event === "end").length;

/** Runs every Lambda twice, and has the collector look at what happened. */
function runLambdas() {
  return act("Running the Lambdas…", async () => {
    const wanted = realLines() + readers.length * tables.length * 2;
    await call("api/run", {});
    await until(() => realLines() >= wanted || full(), 60);
    await call("api/check", {});
    await load();
  });
}

const check = () => act("Checking…", async () => {
  await call("api/check", {});
  await load();
});

/** Hand the agent something to do and follow it until it is finished. */
async function ask(path, body, accepted = () => {}) {
  const before = turnsDone();
  await call(path, body);
  accepted();
  await follow(before);
}

async function follow(before) {
  following = failuresFrom = before;
  await until(() => turnsDone() > before, 900);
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
    const { number: plan, before, edits, fine, repository, reason } = p;
    const { number, url } = await call("api/build", { plan, before, ...edits, fine, repository, reason });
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
  return act("Starting over. AWS can take a few minutes to find the new logs…", async () => {
    const before = state.since;
    await call("api/reset", {});
    chosen = newest = 0;
    await until(() => state.since !== before && state.case.findings, 540,
      "AWS needs longer than usual to find the new logs. The first check follows by itself. Refresh in a few minutes.");
  });
}

// --- Drawing ---------------------------------------------------------------------------------

function button(text, run, kind = "") {
  return h("button", { textContent: text, onclick: run, className: kind, disabled: Boolean(busy) });
}

const pair = (access) => `${clean(access, 80).replace("/", " → ")}`;
const allows = (access, a) => access.allow[a.split("/")[0]].includes(a.split("/")[1]);
const denies = (access, a) => access.deny[a.split("/")[1]].includes(a.split("/")[0]);
const works = (access, a) => allows(access, a) && !denies(access, a);
const same = (x, y) => JSON.stringify(x) === JSON.stringify(y);
const QUIET = ["blocked"];
const QUESTIONS = ["first_time", "unusual_volume"];
const findings = () => state.case.findings ?? [];
const about = (f) => `${f.function}/${f.table}`;

/** Who can read what. `marked` adds what the last check found. */
function matrix(access, marked) {
  const cell = (a) => {
    const kind = marked && findings().find((f) => about(f) === a)?.kind;
    const note = (text) => h("span", { className: "note" }, text);
    if (allows(access, a) && denies(access, a)) return h("td", { className: "excess" }, "Role allows it, table denies it");
    if (denies(access, a)) return h("td", { className: "no" }, "Denied by the table");
    if (!allows(access, a)) {
      return kind === "missing" ? h("td", { className: "missing" }, "No access, keeps trying") : h("td", { className: "no" }, "No access");
    }
    const sure = access.confirmed[a];
    return h("td", { className: QUESTIONS.includes(kind) ? "missing" : "" }, "Can read",
      sure ? note(`confirmed ${clean(sure, 10)}`) : QUESTIONS.includes(kind) ? note(KINDS[kind].toLowerCase()) : null);
  };
  return h("div", { className: "scroll" }, h("table", {},
    h("thead", {}, h("tr", {}, h("th", {}, "Lambda"),
      tables.map((t) => h("th", { scope: "col" }, t)))),
    h("tbody", {}, readers.map((r) => h("tr", {},
      h("th", { scope: "row" }, r),
      tables.map((t) => cell(`${r}/${t}`)))))));
}

const KINDS = {
  conflict: "Should not be there", missing: "Maybe missing", unused: "Not used",
  first_time: "First use", unusual_volume: "Unusual volume", blocked: "Working as intended",
};

/** One step of a plan. The pull request says it in the same words, see `sentence` in change.py. */
function sentence(verb, a) {
  const [reader, table] = clean(a, 80).split("/");
  return {
    remove: `Remove ${reader}'s access to ${table}`,
    deny: `Remove ${reader}'s access to ${table}, and deny it on the table so it stays away`,
    allow: `Let ${reader} read ${table}`,
    confirm: `Leave ${reader}'s access to ${table} as it is, and note that you want it`,
  }[verb];
}
const BECAUSE = {
  conflict: "The table's owner denies it, so the role should not allow it.",
  missing: "It keeps trying, and no owner denies it.",
  unused: "Nobody used it in the whole period.",
};

/** What a plan does, in sentences. They are worked out here from what Build sends, and not by the agent. */
function steps(p) {
  const why = (verb, a) => {
    if (verb === "allow" && denies(p.before, a)) return "This overrules the table's owner, who denies it.";
    return pending(p) && ["allow", "remove"].includes(verb) ? BECAUSE[findings().find((f) => about(f) === a)?.kind] : null;
  };
  const step = (verb, a) => h("li", {}, `${sentence(verb, a)}.`,
    why(verb, a) ? h("span", { className: "why" }, ` ${why(verb, a)}`) : null);
  return h("div", {},
    h("p", {}, pending(p) ? "I will:" : "This plan was to:"),
    h("ol", { className: "will" }, ["remove", "deny", "allow", "confirm"].flatMap((v) => p.edits[v].map((a) => step(v, a)))));
}

/** Where the pull request goes. The agent picked it, and the server checks it again when it is built. */
function target(p) {
  const named = new Set(Object.values(p.edits).flat().flatMap((a) => a.split("/")));
  const places = [...named].filter((name) => state.case.sources?.[name]?.where).map((name) =>
    h("li", {}, `${name}: `, h("code", {}, clean(state.case.sources[name].where, 200))));
  return h("details", {}, h("summary", {}, `In the repository ${clean(p.repository, 100)}`),
    h("p", { className: "soft" }, "The repo finder searched the approved repositories for the code that manages these:"),
    h("ul", {}, places));
}

/** The access this plan leads to. The server works it out again when it is built. */
function afterwards({ before, edits }) {
  const gone = [...edits.remove, ...edits.deny];
  const after = structuredClone(before);
  for (const a of readers.flatMap((r) => tables.map((t) => `${r}/${t}`))) {
    const [reader, table] = a.split("/");
    const put = (list, item, there) => [...list.filter((x) => x !== item), ...(there ? [item] : [])].sort();
    after.allow[reader] = put(after.allow[reader], table, (allows(before, a) || edits.allow.includes(a)) && !gone.includes(a));
    after.deny[table] = put(after.deny[table], reader, (denies(before, a) || edits.deny.includes(a)) && !edits.allow.includes(a));
    if (gone.includes(a)) delete after.confirmed[a];
    else if ([...edits.allow, ...edits.confirm].includes(a)) after.confirmed[a] = "with this plan";
  }
  return after;
}

const holds = ({ edits }, access) =>
  edits.allow.every((a) => works(access, a)) && edits.confirm.every((a) => access.confirmed[a]) &&
  edits.deny.every((a) => denies(access, a)) && ![...edits.remove, ...edits.deny].some((a) => allows(access, a));

/** Every plan of this round, the last one written at the end, with what GitHub and AWS say became of it. */
function plans() {
  const written = new Map(); // by number. One that is written again moves to the end
  for (const e of agentEvents().filter((x) => x.event === "proposed")) {
    written.delete(e.plan);
    written.set(e.plan, e);
  }
  return [...written.values()].map((e) => {
    const edits = Object.fromEntries(["allow", "remove", "deny", "confirm"].map((v) => [v, listed(e[v])]));
    const p = { number: Number(e.plan), before: e.before, edits, fine: listed(e.fine), repository: String(e.repository ?? ""), reason: String(e.reason ?? "") };
    p.pull = state.pulls?.find((x) => x.plan === p.number);
    if (p.pull?.state === "merged") {
      p.status = holds(p, state.access) ? "Merged and in place"
        : state.wanted && holds(p, state.wanted) ? "Merged, waiting for the deployment" : "Merged, but changed since";
    } else if (!same(p.before, state.access)) p.status = "Outdated";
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
    all.length > 1 ? h("div", { className: "actions tabs" }, [...all].sort((a, b) => a.number - b.number).map(tab)) : null,
    h("h3", {}, `Plan ${p.number}`,
      h("span", { className: "status" }, p.status)),
    steps(p),
    target(p),
    pending(p) ? leftovers(p) : null,
    h("p", { className: "soft" }, "Why, in the agent's own words, which may be wrong:"),
    h("blockquote", {}, clean(p.reason, 600)),
    pending(p) ? h("details", {}, h("summary", {}, "Who can read what afterwards"), matrix(afterwards(p))) : null,
    buildable(p) ? h("p", { className: "ask" }, "Should I?") : null,
    planActions(p));
}

const pending = (p) => ["Ready to build", "Waiting for your merge"].includes(p.status);

/** What this plan does not deal with, worked out here so that it shows even if the agent says "all done". */
function leftovers(p) {
  const named = Object.values(p.edits).flat();
  const rest = findings().filter((f) => !QUIET.includes(f.kind) && ![...named, ...p.fine].includes(about(f)));
  const list = (some) => some.map((f) => `${pair(about(f))} (${KINDS[f.kind].toLowerCase()})`).join(", ");
  const [open, wrong] = [rest.filter((f) => QUESTIONS.includes(f.kind)), rest.filter((f) => !QUESTIONS.includes(f.kind))];
  return h("div", {},
    wrong.length ? h("p", { className: "warning" }, `This plan leaves some things as they are: ${list(wrong)}.`) : null,
    open.length ? h("p", { className: "question" }, `Also stands out: ${list(open)}. If it should go, tell the agent.`) : null,
    p.fine.length ? h("p", {}, `The agent thinks this is fine as it is: ${p.fine.map(pair).join(", ")}. That is its own judgement, not yours.`) : null,
    rest.length ? null : h("p", {}, "This plan deals with everything that stood out."));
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
  const node = button(`Yes, build plan ${p.number}`, () => build(p), "main");
  if (!state.github) node.disabled = true;
  return h("div", { className: "actions" }, node, soft(
    !state.github ? "This page cannot reach GitHub. If its key is not stored yet, run connect-github.sh."
      : `Opens a pull request with exactly these steps. Nothing changes until you merge it. To change something, tell the agent.${
        older ? ` Pull request #${older.number} is closed instead.` : ""}`));
}

function controls(hasPlan) {
  return h("div", { className: "actions" },
    button("Ask the agent to review", review, hasPlan ? "" : "main"),
    button("Run the Lambdas", runLambdas),
    button("Check now", check));
}

const FACTS = {
  conflict: () => "The role allows it, but the owner of the table denies it. The deny wins.",
  missing: (n) => `Refused up to ${count(n.most_refused_in_a_day, "time", "times")} a day. Nothing allows it, and no owner denies it.`,
  unused: () => `Allowed, but not used in ${state.case.window_days} days.`,
  first_time: () => `Never used before in ${state.case.window_days} days.`,
  unusual_volume: (n) => `${n.worked_today} reads today, compared to ${n.worked_a_day_on_average_before} a day before.`,
  blocked: (n) => `Refused up to ${count(n.most_refused_in_a_day, "time", "times")} a day, because the owner of the table denies it.`,
};

/** The collector's case file. The agent gets the same, and nothing else from the logs. */
function findingSection() {
  const { at, access } = state.case;
  const stale = at && !same(access, state.access);
  return h("section", { id: "findings" }, h("h2", {}, "What stands out"),
    !at ? h("p", {}, "No check yet.")
      : findings().length ? h("ul", { className: "findings" }, findings().map((f) => h("li", {},
        h("span", { className: `label ${QUIET.includes(f.kind) ? "quiet" : ""}` }, KINDS[f.kind]),
        h("strong", {}, pair(about(f))), h("p", {}, FACTS[f.kind](f.facts)))))
        : h("p", {}, "Nothing."),
    stale ? h("p", { className: "warning" }, "Access has changed since this check. Press Check now.") : null,
    at ? h("p", { className: "soft" }, `Checked ${time(at)} by fixed rules, without AI. It checks once a day and emails you what is new.`) : null,
    controls(plans().some(pending)));
}

const count = (n, one, many) => `${n} ${n === 1 ? one : many}`;
const listed = (value) => (Array.isArray(value) ? value.map(String) : []);
const editWords = (input) => ["remove", "deny", "allow", "confirm"]
  .flatMap((v) => listed(input[v]).map((a) => sentence(v, a))).join(". ") || "nothing";

/** What each tool did, in words. The names and arguments were picked by the model. */
const TOOLS = {
  list_findings: (e) => `Asked the collector what stands out: ${count(listed(e.result.findings).length, "finding", "findings")}.`,
  look_closer: (e, input) => {
    const days = Array.isArray(e.result.days) ? e.result.days : [];
    const sum = (what) => days.reduce((n, d) => n + Number(d[what]), 0);
    return `Asked the collector about ${pair(`${input.function}/${input.table}`)} over ${count(Number(input.days), "day", "days")}: ${sum("worked")} worked, ${sum("refused")} refused.`;
  },
  test_change: (_e, input) => `Tested a change: ${editWords(input)}.`,
  propose_change: (e) => `Wrote plan ${Number(e.result.plan)}.`,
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

/** Why the agent stopped is shown once, for the message just sent. The agent's log keeps all of it. */
function turnView(events, i, all) {
  const doneBefore = all.slice(0, i).filter((t) => t.at(-1).event === "end").length;
  const justNow = failuresFrom !== null && doneBefore >= failuresFrom;
  const steps = events.filter((e) => e.event === "tool");
  const text = (kind) => events.filter((e) => e.event === kind).map((e) => clean(e.text ?? e.detail, 4000));
  return h("li", {},
    h("p", { className: "you" }, h("span", { className: "who" }, "You"), text("asked").join(" ")),
    steps.length
      ? h("ol", { className: "steps" }, steps.map((e) =>
        h("li", { className: e.result?.error ? "refused" : "" }, toolStep(e))))
      : null,
    events.filter((e) => e.event === "said").map((e) =>
      h("p", { className: "reply" }, h("span", { className: "who" }, "Agent"), plain(e.text))),
    text("note").map((t) => h("p", { className: "soft" }, t)),
    text("failed").map((t) => (justNow
      ? h("p", { className: "warning" }, `It stopped: ${t}`)
      : h("p", { className: "soft" }, "This one was not finished."))),
    events.at(-1).event === "waiting"
      ? h("p", { className: "soft" }, "Amazon Bedrock allows this account only so many tokens per minute. The agent is waiting for more. If there are none after 2 minutes, it stops and says so.")
      : null);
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

/** One log per table, with every attempt to read it. The collector reads the same three. */
function logSection() {
  const row = ({ at, reader, outcome, why, made_up, text }) => h("tr", {},
    h("td", {}, time(at), made_up ? h("span", { className: "note" }, "made up") : null),
    h("td", {}, clean(reader, 80)),
    h("td", {}, outcome === "ok" ? "Read it" : `Refused, ${clean(why, 80)}`),
    h("td", {}, clean(text)));
  return h("section", { className: "log" }, h("h2", {}, "Table logs"),
    h("p", { className: "soft" }, "Every attempt to read each table. Strangers wrote the text column, and some of it is planted to fool an AI. The agent never gets it. The collector counts these lines and passes on numbers."),
    tables.map((t) => h("details", { id: `log-${t}`, open: openLogs.has(t),
      ontoggle: (e) => (e.target.open ? openLogs.add(t) : openLogs.delete(t)) },
      h("summary", {}, `${t} (${state.tables[t].length})`),
      state.tables[t].length
        ? h("div", { className: "scroll" }, h("table", {},
          h("thead", {}, h("tr", {}, ["Time", "Lambda", "Result", "Text"].map((x) => h("th", { scope: "col" }, x)))),
          h("tbody", {}, [...state.tables[t]].reverse().map(row))))
        : h("p", {}, "Nothing yet."))));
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
    h("p", { className: "soft" }, "Starting over puts the rows back, clears the plans and the chat, and writes a made-up month of activity. The collector then looks at it and emails you as if it were new. It does not touch permissions. For the wrong ones back, press Revert on the merged pull request."),
    h("div", { className: "actions" }, button("Start over", startOver)));
}

function draw() {
  $("round").textContent = state.since ? `Started ${time(state.since)}` : "Press Start over to begin";
  $("account").hidden = false;
  $("refresh").disabled = Boolean(busy);
  $("main").replaceChildren(
    ...[
      h("section", {}, h("h2", {}, "Who can read what"), matrix(state.access, true)),
      findingSection(),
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
