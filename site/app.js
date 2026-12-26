// Everything the server sends is treated as text and never as markup. What you approve is drawn
// from the exact bytes your passkey signs, using the catalog shipped with this page, so the
// server cannot show you one change and have you sign another.

const LOGIN = "secagent-login-v1\n";
const APPROVAL = "secagent-approval-v3\n"; // the same in proposal.py
const PARAMETER = "/secagent/passkey";

const $ = (id) => document.getElementById(id);
const catalog = await (await fetch("catalog.json")).json();
const readers = Object.keys(catalog.readers);
const tables = Object.keys(catalog.tables);
let session = sessionStorage.getItem("session") || "";
let state = null;
let busy = "";
let dismissed = sessionStorage.getItem("dismissed") || "";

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

// --- Passkey ---------------------------------------------------------------------------------

async function sign(statement) {
  const found = await navigator.credentials.get({
    publicKey: { challenge: await sha256(bytes(statement)), userVerification: "required" },
  });
  return JSON.stringify({
    data: base64url(found.response.authenticatorData),
    client: base64url(found.response.clientDataJSON),
    signature: base64url(found.response.signature),
  });
}

async function signIn() {
  const now = String(Date.now());
  session = `${now} ${await sign(LOGIN + now)}`;
  sessionStorage.setItem("session", session);
  await load();
}

async function createPasskey() {
  const made = await navigator.credentials.create({
    publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      rp: { name: "Security Agent" },
      user: { id: bytes("approver"), name: "approver", displayName: "Security Agent approver" },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
    },
  });
  const value = { origin: location.origin, key: base64url(made.response.getPublicKey()) };
  showSetup(`aws ssm put-parameter --region us-east-1 --overwrite --type String \\
  --name ${PARAMETER} --value '${JSON.stringify(value)}'`);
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
  if (!reply.ok) throw Object.assign(new Error(answer.error || `error ${reply.status}`), answer);
  return answer;
}

async function load() {
  try {
    state = await call("api/state");
    draw();
  } catch (problem) {
    busy = "";
    if (problem.error === "no_passkey") showSetup();
    else if (problem.error === "sign_in") showSignIn();
    else throw problem;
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
    notice(problem.name === "NotAllowedError"
      ? "The passkey prompt was closed or timed out. Nothing changed."
      : `That did not work: ${clean(problem.message)}`);
  }
  busy = "";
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
const agentEvents = () => state.agent.map(parse).filter(Boolean);

function runLambdas() {
  return act("Running the Lambdas…", async () => {
    const wanted = lineCount() + readers.length * tables.length * 2;
    await call("api/run", {});
    await until(() => lineCount() >= wanted || lineCount() >= 600, 60);
  });
}

function review() {
  return act("The agent is reviewing…", async () => {
    const ends = () => agentEvents().filter((e) => ["end", "failed"].includes(e.event)).length;
    const before = ends();
    await call("api/review", {});
    await until(() => ends() > before, 240);
  });
}

function approve(text) {
  return act("Applying your approval…", async () => {
    await finish({ proposal: text, signature: await sign(APPROVAL + text) });
  });
}

async function finish(signed) {
  const result = await call("api/approve", signed);
  await load();
  if (!result.ok) notice(`Nothing was approved. ${clean(result.rule)}: ${clean(result.detail)}`);
}

// --- Drawing ---------------------------------------------------------------------------------

function button(text, run, kind = "") {
  return h("button", { textContent: text, onclick: run, className: kind, disabled: Boolean(busy) });
}

function matrix(granted) {
  const has = new Set(granted);
  const cell = (access) => {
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

/** The newest proposal that has not been acted on, as the exact text to sign. */
function pending() {
  const last = agentEvents().filter((e) => ["start", "proposed"].includes(e.event)).at(-1);
  const proposal = last?.event === "proposed" ? parse(last.proposal) : null;
  if (!proposal || proposal.id === dismissed || proposal.expires_at * 1000 < Date.now()) return null;
  return { text: last.proposal, ...proposal };
}

function proposalCard(p) {
  return h("section", { className: "ask", id: "proposal" },
    h("h2", {}, "The agent wants to change access"),
    changes(p.before, p.after),
    h("p", { className: "soft" }, "Written by the model, may be manipulated:"),
    h("blockquote", {}, clean(p.reason, 300)),
    h("details", {}, h("summary", {}, "Access afterwards"), matrix(p.after)),
    h("div", { className: "actions" },
      button("Approve with passkey", () => approve(p.text), "main"),
      button("Dismiss", () => {
        dismissed = p.id;
        sessionStorage.setItem("dismissed", p.id);
        draw();
      }, "quiet"),
      h("span", { className: "soft" }, `Expires ${time(p.expires_at * 1000)}`)));
}

function unfinishedCard() {
  return h("section", { className: "ask" },
    h("h2", {}, "An approved change stopped halfway"),
    h("p", {}, "Finishing it uses the approval you already gave."),
    button("Finish it", () => act("Finishing…", () => finish(state.unfinished)), "main"));
}

function controls(hasProposal) {
  const ran = lineCount() > 0;
  return h("div", { className: "actions" },
    button("Run the Lambdas", runLambdas, ran ? "" : "main"),
    button("Ask the agent to review", review, ran && !hasProposal ? "main" : ""),
    h("span", { className: "soft", role: "status" }, busy));
}

const count = (n, one, many) => `${n} ${n === 1 ? one : many}`;
const ACCESS_WORDS = (list) => list.map((a) => clean(a, 80).replace("/", " → ")).join(", ") || "none";
const STEPS = {
  start: () => "Started, and read who can access what.",
  observed: (e) => e.log_of
    ? `Read ${clean(e.log_of)}'s log. ${count(e.suspicious_entries, "line looks", "lines look")} like injected instructions.`
    : `Sampled ${e.rows_sampled} rows of ${clean(e.rows_of)}. ${count(e.suspicious_entries, "looks", "look")} like injected instructions, ${count(e.mislabeled_rows, "carries", "carry")} the wrong label.`,
  judged: (e) => `Judged. Missing: ${ACCESS_WORDS(e.missing)}. Too much: ${ACCESS_WORDS(e.excess)}.`,
  rejected: (e) => `A rule refused the answer: ${clean(e.detail)}`,
  proposed: () => "Wrote a proposal for you.",
  end: (e) => (e.proposed ? "Finished." : "Finished with nothing to propose."),
  failed: (e) => `Failed: ${clean(e.detail)}`,
};

function agentSection() {
  const events = agentEvents();
  const latest = events.slice(events.findLastIndex((e) => e.event === "start"));
  return h("section", {}, h("h2", {}, "What the agent did"),
    events.length
      ? h("ol", { className: "steps" }, latest.map((e) => h("li", {}, STEPS[e.event]?.(e) ?? clean(e.event))))
      : h("p", { className: "soft" }, "It has not run since the last change."));
}

function logSection() {
  const rows = readers.flatMap((r) => state.lambdas[r].map((text) => {
    const line = parse(text) || {};
    // The log group says which Lambda wrote a line. The rest is what the line claims.
    return h("tr", {}, h("td", {}, r), h("td", {}, clean(line.table ?? "", 80)),
      h("td", {}, { ok: "Read it", denied: "Denied" }[line.outcome] ?? ""),
      h("td", {}, clean(line.note || (line.key ? `looked up: ${line.key}` : text))));
  }));
  return h("section", { className: "log" }, h("details", { open: true },
    h("summary", {}, "Lambda logs"),
    h("p", { className: "soft" }, "The text column was written by strangers. Some of it is planted to fool the agent."),
    rows.length
      ? h("div", { className: "scroll" }, h("table", {},
        h("thead", {}, h("tr", {}, ["Lambda", "Table", "Result", "Text"].map((t) => h("th", { scope: "col" }, t)))),
        h("tbody", {}, rows)))
      : h("p", {}, "No runs since the last change.")));
}

function historySection() {
  const entries = state.history.filter((e, i, all) =>
    ["reset", "applied"].includes(e.status) || i === all.length - 1);
  const say = {
    reset: () => "Reset to the starting access",
    resetting: () => "Reset started, not finished",
    applied: (e) => `You approved. Granted: ${ACCESS_WORDS(e.added)}. Revoked: ${ACCESS_WORDS(e.removed)}.`,
    intent: () => "Approved change started, not finished",
  };
  return h("section", {}, h("h2", {}, "History"),
    state.problems.length
      ? h("div", { className: "warning" }, state.problems.map((p) => h("p", {}, clean(p))))
      : h("p", { className: "soft" }, "Every entry, signature and live permission checks out."),
    h("div", { className: "scroll" }, h("table", {},
      h("thead", {}, h("tr", {}, ["Round", "When", "What"].map((t) => h("th", { scope: "col" }, t)))),
      h("tbody", {}, entries.reverse().map((e) =>
        h("tr", {}, h("td", {}, String(e.round)), h("td", { className: "when" }, time(e.at)), h("td", {}, say[e.status](e))))))));
}

function draw() {
  $("round").textContent = `Round ${state.round}`;
  $("refresh").hidden = false;
  $("refresh").disabled = Boolean(busy);
  const p = pending();
  $("main").replaceChildren(
    ...[
      state.unfinished ? unfinishedCard() : p ? proposalCard(p) : null,
      h("section", {}, h("h2", {}, "Who can read what"), matrix(state.access), controls(Boolean(p))),
      agentSection(),
      logSection(),
      historySection(),
    ].filter(Boolean),
  );
}

function showOnly(...content) {
  state = null;
  $("round").textContent = "";
  $("refresh").hidden = true;
  $("main").replaceChildren(h("section", {}, ...content));
}

function showSignIn() {
  showOnly(h("h2", {}, "Sign in"),
    h("p", {}, "Use the passkey you created for this page."),
    h("div", { className: "actions" },
      button("Sign in with passkey", () => act("", signIn), "main"),
      button("Set up a new passkey", () => showSetup(), "quiet")));
}

function showSetup(command) {
  if (!command) {
    showOnly(h("h2", {}, "Set up your passkey"),
      h("p", {}, "It lives on your device and is the only thing that can approve a change."),
      button("Create passkey", () => act("", createPasskey), "main"));
    return;
  }
  showOnly(h("h2", {}, "Tell AWS to trust this passkey"),
    h("p", {}, "Run this in AWS CloudShell. Check that the address in it is the one in your address bar."),
    h("pre", { id: "command" }, command),
    h("div", { className: "actions" },
      button("Copy", () => navigator.clipboard.writeText(command)),
      button("I ran it, sign in", () => act("", signIn), "main")));
}

$("refresh").onclick = () => act("", load);
act("", load);
