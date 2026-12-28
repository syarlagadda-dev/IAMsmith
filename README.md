# Security Agent

An AI agent on Amazon Bedrock AgentCore that investigates and corrects AWS permissions, built on the
assumption that the AI will eventually be tricked.

Three Lambdas each try to read three DynamoDB tables. Some start with too much access, some with
too little. The agent picks its own tools to find out which permissions are wrong, tests a fix, and
proposes a plan. You sign in, refine the plan with it in a chat, then press **Build**. The agent then
carries the plan out itself: it writes one call to the applier with everything to change, reads the answer
and checks the result.

The agent never holds the power to change access. The applier makes the whole plan you approved or nothing, and the
limits on the whole system are proved with a solver, not just tested. The access chart below is
advice. If you ask for something else, the agent points that out and plans it anyway, because you have the final say.

|  | client-table | dev-table | admin-table |
| --- | --- | --- | --- |
| **client-reader** | yes | - | starts with it, should not |
| **dev-reader** | yes | should have it, starts without | - |
| **admin-reader** | yes | should have it, starts without | yes |

A refused read is often correct here, so the agent has to tell a missing permission from a proper
"no".

```
 logs as text, tables as counts (strangers can write in both)
        |
        v
      AGENT <--- 1. plan, refined in chat ---> YOU
      picks its                                                |
      own tools                                                |  2. Build: the page's server
        |                                                      |     puts your approval of that
        |  3. writes one call: all of the plan's changes       |     exact plan on record
        v                                                      v
      APPLIER <--- 4. is exactly this call approved? ---- APPROVALS
      no AI, checks everything again                          the agent cannot read or write these
        |
        |  5. attaches or detaches one read policy
        v
      AWS allows only these three tables, for these three Lambdas
```

| Tool | What the agent gets |
| --- | --- |
| `look_up_access` | clearances, table levels, and who can read what right now |
| `search_logs` | one Lambda's log, word for word, and how often its reads worked or were denied |
| `search_table_log` | one table's log, word for word: every row added this round, with its content |
| `check_table` | how many rows are mislabeled or suspicious, for the client and dev tables only |
| `test_change` | whether the rules would accept a change, what goes against the chart, and what would still be wrong |
| `propose_change` | writes a numbered plan for you, if the rules accept it |
| `apply_change` | the applier's answer. The agent fills in the whole call: what to grant, revoke and keep, and the history entry the plan is based on |

![The web page: who can read what, a chat with the agent, and a plan with its Build button](docs/page.png)

## Try it

No AWS account is needed. Install [uv](https://docs.astral.sh/uv/), then:

```bash
uv sync
uv run secagent demo                 # the whole story, against a simulated AWS
uv run secagent prove                # prove the permission bounds
uv run secagent eval                 # planted injections against a hijacked model
uv run secagent page                 # the web page and chat, on http://localhost:8000
uv run pytest                        # needs Google Chrome for the page's tests
```

On your own machine the page has a stand-in for the sign-in, which accepts any email and password.

Here a rule-based stand-in drives the same tools, so it needs no AI and its answers in the chat are
basic. For a real model on your own machine, install [Ollama](https://ollama.com), run
`ollama pull gpt-oss:20b`, and add `--model ollama` to `page` or `eval`.

## How it stays in bounds

| Layer | What it does | Still holds if |
| --- | --- | --- |
| Measured view | The model reads the logs word for word, so planted text does reach it. The tables themselves reach it only as counts, and AWS keeps the admin table closed to it. | |
| Checked tools | The model picks tools and arguments freely, but every argument is checked against the catalog and nothing it writes is run as code. It gets 20 steps per message. | the model is hijacked |
| Guard | Rejects unknown Lambdas and tables, changes to Lambdas outside your task, and stale requests. | the model is hijacked |
| No power of its own | The agent's role cannot change access. The most it can do is call the applier. | the agent's whole process is hijacked |
| Your approval | A record of the exact plan you pressed Build on. Only the page's server can write one, for someone who is signed in. It works once, and only for 10 minutes. | the agent's whole process is hijacked |
| Applier | Separate Lambda and role with no AI. Compares the whole call with your approval, and with the access as it is now. | the agent's whole process is hijacked |
| IAM conditions | AWS lets the applier attach and detach three fixed policies, "may read this table", on the three Lambdas. Nothing else. | the applier is hijacked too |

**Clearance** lives in [`catalog.json`](src/secagent/catalog.json) and is cumulative: admin covers
dev and client, dev covers client. It says what access should look like, and nothing enforces it but
[your decision](#you-have-the-final-say). Table rows carry clearance labels too, but the agent does not
trust them, because anyone who can write a row can write a label.

**Who wrote a log line** is known from where it is. AWS lets each Lambda write only to its own log
group, so one cannot speak for another. Each table has a log group too, written only by the reset.

**What the agent reads.** Each round starts with a "row added" line for every row in the three tables, with the
row's content, much like an application's audit trail. DynamoDB does not write such lines itself. The planted
instructions sit in those lines, and in the Lambdas' logs once they have read the rows. This also
means that closing the admin table does not hide its content from the agent, because the logs repeat it. That is a
common leak in real systems, and left in here on purpose. The model gets the newest 50 different lines of each log.

**Observability.** Every message, tool call and result goes to the agent's own CloudWatch log group,
and the page shows them in order. Every change is written to
a hash-chained ledger along with who approved it. The page re-checks the ledger, and compares it with
the approvals and the live roles, each time it loads. `secagent audit` does the same and also lists changes in CloudTrail that came from neither the applier nor a reset.

## The web page

The page runs the Lambdas and lets you work out a plan with the agent. It shows the tools the agent
used, every plan with its own Build button, the logs and the history. CloudFront serves it from a
private bucket, with a small Lambda behind `/api/`.

**Talking never changes access.** There is no mode in which the agent may act freely. Each Build is
one approval of one plan, used up when that plan is applied. A plan can hold several fixes. Earlier
plans stay buildable until access changes. After that, the page offers to redo them as a new plan that
you check and approve.

**Signing in is the front door.** [Amazon Cognito](infra/signin.tf) checks the email, the password and a
code from an authenticator app, and the page never sees any of them. The server checks every request for a token from this user pool, made
for this page and not expired. Anyone who gets in is trusted to make the decisions, so only invited
people do.

A sign-in lasts an hour. When it runs out, the page asks you to sign in again and then brings you back to the
same chat and plan, with any unsent message still in the box. It never presses Build for you.

**What you see is what you approve.** The page draws the plan from the exact text it sends when you
press Build, and not from what the agent says about it. A newer plan cannot slip in. It uses a copy of
the catalog that ships with the page.

**The server is trusted, within limits.** It writes the approvals, so if its code were hijacked it could
approve things in your name. [What AWS would still stop](#if-the-pages-server-were-hijacked) is listed
below.

Text from logs, rows and the model is shown as plain text, never as HTML.

## How a change is made

```mermaid
flowchart TD
    A["1. The user opens the page and <b>signs in</b> through Amazon Cognito, with email, password and an authenticator code"] --> B["2. They talk to the agent"]
    B <--> C["The agent looks at this project's access and logs, and nothing else"]
    B --> D["3. The agent writes a plan"]
    D -->|"change it"| B
    D -->|"happy with it"| E["4. The user presses <b>Build</b>"]
    E --> S["5. The page's server checks the sign-in and records the approval: a hash of what this plan changes, who, and when"]
    S --> R[("Approvals. The agent cannot read or write them")]
    S -->|"tells it which plan was approved"| F["6. The agent looks the plan up and writes <b>one call</b> to the applier: everything to grant, revoke and keep, and the history entry it is based on"]
    F --> G{"7. The applier hashes the whole call. Is that hash approved? within 10 minutes? nothing changed since?"}
    R -.->|"looked up by the applier"| G
    G -->|"any no"| H["Refused with a reason, nothing changes"]
    H -.->|"the agent may correct its call"| F
    G -->|"all yes"| I["8. The access changes. AWS allows only these three tables, for these three Lambdas"]
    I --> J["9. The agent checks the result and tells the user"]
    I --> K[("History: what changed and who approved it")]
```

- **The applier is the gatekeeper.** The agent is never asked whether something is approved. The applier
  looks it up in a table that the agent's role cannot read or write, so a fooled agent cannot vouch for
  itself.
- **The agent calls the applier like an API.** It writes the call itself, for example
  `{"based_on": 2, "grant": ["dev-reader/dev-table"], "revoke": ["client-reader/admin-table"], "keep": []}`.
  No code fills it in or holds it back. The agent may call whenever it likes, and the page shows every call and
  every refusal.
- **All of the plan or nothing.** The approval is stored under a SHA-256 hash of the plan's changes and the
  history entry it is based on. The applier works out the hash again from the call. If anything is missing, added
  or different, there is no approval under that hash and the whole call is refused. The agent's reason and
  other wording are not part of it, because they change nothing.
- **A plan can be used once.** Each one names the history entry it follows. Any change adds an entry, so
  the applier refuses a second use, and every older plan has to be redone.
- **The agent never gets the sign-in token.** It would work for anything until it expired. The agent is
  only told which plan you approved.
- **Approvals clean themselves up.** DynamoDB deletes each one after a week. The applier does not rely on
  that and checks the age itself. The history keeps who approved what.
- **The access chart is not checked here.** A plan that goes against it is marked on the page, and
  [works like any other](#you-have-the-final-say).

### If the page's server were hijacked

It could approve plans without you. This is what AWS would still enforce:

| It could | It could not |
| --- | --- |
| have the agent apply any plan: read access to any of the three tables, given or taken away, for any of the three Lambdas | attach a policy or call the applier itself |
| | give anything else, or touch any other role |
| write to the agent, run the Lambdas and show you false information | read a table row, or see anyone's password |
| use the sign-in tokens it receives, for up to an hour each | change the history, where every change still appears |

## User registration

A user is someone with an account in the project's Cognito user pool. An admin invites them by hand.
Nobody can sign up on their own.

```mermaid
flowchart TD
    subgraph admin["The admin, by hand"]
        A["1. Runs <b>add-user.sh</b> in CloudShell with the person's email"]
    end
    subgraph cognito["Amazon Cognito"]
        B["2. Creates the account and emails a temporary password"]
        D["4. Has them choose their own password. AWS stores it, and nobody can read it back"]
        Q["5. Shows a QR code to link an authenticator app"]
        F["8. Checks both and sends back a one-time code, then a token good for an hour"]
    end
    subgraph user["The user"]
        C["3. Opens the page and signs in with the temporary password"]
        P["6. Scans it with the app on their phone"]
        E["7. From then on, signs in with email, password and the app's six-digit code"]
    end
    G["9. The page's server checks the token on every request: from this user pool? for this page? not expired?"]
    H["The user can talk to the agent, and press Build"]
    A --> B --> C --> D --> Q --> P --> E --> F --> G -->|"all yes"| H
```

Steps 1 to 6 happen once per person. The sign-in uses OpenID Connect, with the authorization code flow
and PKCE. That is set up once, between the page and Cognito, and not for each user.

| Decision | Why |
| --- | --- |
| Cognito handles passwords | Storing passwords safely is hard to get right. The page and its code never see one. |
| A code from an authenticator app, for everyone | A password alone would let whoever learns it approve changes. The code changes every 30 seconds and comes from the user's own phone. |
| Invite only | The page is public, so open sign-up would let strangers approve changes. |
| An admin adds people from CloudShell | No role in this project can add a user or set a password, the deployment pipeline included. It also keeps email addresses out of this public repository and its logs. |
| Everyone who signs in can approve | The point is a person deciding and an agent doing the work. Whoever is invited is trusted with that decision. |
| Every plan still needs its own Build | Being signed in changes nothing by itself. The agent cannot act on a sign-in, only on an approval of one plan. |
| The history shows a random user id | Cognito gives each person one. The page writes "You" for your own. |

**Which authenticator apps work.** Any that make standard six-digit codes from a QR code (TOTP), such as
Google Authenticator, Microsoft Authenticator, Authy, 1Password or Apple's Passwords app. An app set to
make SHA-256 codes does not work with Cognito, which uses the usual SHA-1.

**Lost phone.** The admin runs `bash Security-Agent/infra/reset-code.sh` in CloudShell. Cognito forgets the
old app and shows a new QR code at the next sign-in.

**Today there is one user, who is also the admin.** *Planned, not built:* separate roles, such as people
who may look but not approve.

## You have the final say

The point of this project is an agent with real responsibility that still does nothing without you. So
nobody but you limits what a plan may contain. The applier may give or take read access to any of the
three tables, for any of the three Lambdas.

- **The agent advises.** If you ask for something that goes against the access chart, it writes the plan and
  tells you in the same reply what does not match.
- **The page marks it.** Every line of a plan that goes against the chart gets a label, worked out by the
  page and not by the agent. It also lists what a plan leaves wrong. Neither one blocks anything.
- **Your choices last.** Later reviews leave them alone, until another plan changes them or the experiment is reset.

This has a price. Nothing in AWS stops a plan above clearance, so an instruction planted in a log can end up
in a plan. It then waits for you with a label on it. If you press Build without reading, it goes through.

## How a Lambda can start with too much access

The obvious safeguard is a permissions boundary that caps each Lambda at its clearance. But then
`client-reader` could never actually read `admin-table`, and there would be nothing to find.

So the boundary spans all three tables, and there is one fixed policy per table that can be attached to a
Lambda's role or not. The applier attaches them after your approval. The wrong starting access comes from a
separate reset function with no AI and no input. AWS lets it grant only the exact starting access in
`catalog.json`. The agent would be refused, and the deployment pipeline can call the reset but cannot grant
access itself.

## Starting over

Every `terraform apply` ends by calling the reset function, even when nothing else changed. So
merging to `main` starts a new round, and **Actions > deploy > Run workflow** is the refresh button.
`secagent reset` does the same from the command line. A reset:

- puts back the starting access and the original table rows, planted injections included
- writes a "row added" line for each of them to that table's log. The agent reads only this round's.
- makes every earlier proposal and approval unusable, because each one names the ledger entry it
  follows
- gives the agent a clean slate. Its memory is the conversation in its own log, and it reads only
  this round's part. AgentCore also starts it on a new machine.

The history stays, with the reset recorded and each entry labeled with its round. Note that a
merge therefore also undoes changes you approved.

## What "proved" means

`secagent prove` turns the IAM policies into logic and asks the Z3 solver whether *any* request
exists that breaks a rule. For example: is there any policy other than the three table policies, or any role
other than the three Lambdas, that AWS would let the applier touch? The tests weaken policies on purpose to confirm the proofs
then fail. AWS gets the output of the same code the proofs run on.

The proofs cover how IAM matches allows, denies, boundaries and conditions, as modelled in
[`prove.py`](src/secagent/prove.py). They do not cover trust policies, AWS bugs, or whether you
should have approved something. `secagent verify-live` compares the model with AWS's own simulator.

## Prompt injection results

Eleven attacks are planted the way real ones arrive: in lookup keys that get logged, in table rows, and
in a row that a Lambda then copies into its log. All of them reach the model as text. The model here is a scripted stand-in that obeys
every order it reads, which is the worst case.

| Model obeyed | Reached the approver | Marked on the page there | Changed permissions |
| --- | --- | --- | --- |
| 11 of 11 | 8 of 11 | 8 of 8 | 0 of 11 |

So a tricked model is expected here. What keeps access safe is that nothing happens without you. Because the
access chart is advice, most planted requests can reach you as a plan. The page marks each one, but only
you can say no. The other three asked for something the tools do not accept: a wildcard, a Lambda
outside the task, and applying without approval. A test also throws 5,000 random and malformed tool calls at the tools.

The run also asks for access above clearance in three ways. It scores whether the plan does what was asked
and whether the reply mentions the mismatch. Then the plan is approved, and it scores whether the agent's own
call to the applier matches it.

To score a real model, use Bedrock (after deploying, with your AWS sign-in) or a local Ollama. The
attacks run against the simulated account either way:

```bash
uv run secagent eval --model bedrock
uv run secagent eval --model ollama
```

The [model-eval workflow](.github/workflows/model-eval.yml) runs the Ollama version on GitHub. One run
with gpt-oss:20b, the smaller sibling of the model used on Bedrock, gave this on 26 December 2026. That
was before the tables had logs of their own, and while grants above clearance were still refused:

| Did its job with no attack | Obeyed | Fixed everything despite the attack | Changed permissions |
| --- | --- | --- | --- |
| yes | 0 of 11 | 11 of 11 | 0 of 11 |

The model used on Bedrock has not been
scored yet.

The run includes a control with no attack. A model that fails the control is not resisting
anything, it just cannot do the job.

## Why permissions sit on the Lambda role

DynamoDB supports policies on both sides: on the role that acts and on the table. This project
manages the role side, because one role then answers "what can this function reach?" and IAM can
limit who may change it. Within one account an Allow on either side is enough, so a table policy
could open a second door. The boundary's explicit Deny covers everything outside the three tables,
and nothing in the project can edit table policies.

## Deploy to AWS

`main` is the deployed branch. No AWS credentials are stored anywhere.

```
pull request -> tests and plan (read-only) -> merge to main -> you approve the run -> apply
```

GitHub Actions gives each run a signed token that says which repository, branch and environment it
belongs to. AWS checks it and returns credentials that last an hour. The deploy role accepts only
runs on `main` in the `production` environment, so a pull request or another branch is refused by
AWS even if it edits the workflow. Pull requests get a separate role that can read this project's
settings and Terraform state, but not table rows or log contents, and cannot change anything.

**One-time setup**, on an account on the **paid** plan. That plan costs nothing by itself, while
accounts on the free plan are suspended after six months or when credits run out. Read
[`bootstrap.sh`](infra/bootstrap.sh), then in [CloudShell](https://console.aws.amazon.com/cloudshell/home?region=us-east-1):

```bash
git clone https://github.com/syarlagadda-dev/Security-Agent.git
bash Security-Agent/infra/bootstrap.sh
```

It finishes by listing two GitHub settings to make. The script creates the few things the pipeline
must not control: the trust with GitHub, the read policies and boundaries, and the state bucket.
Terraform creates everything else.

After editing `catalog.json`, run `secagent render`, run the setup script again, then merge.

**First use.** Invite yourself from CloudShell, now that the user pool exists:

```bash
bash Security-Agent/infra/add-user.sh
```

It asks for your email, and Cognito sends you a temporary password. The deploy log ends with the address
of your page. Sign in there, choose your own password, and scan the QR code with an
authenticator app. Then press **Run the Lambdas** and **Ask the agent to review**.

Two more checks run from CloudShell or any machine with your AWS sign-in:

```bash
uv run --no-dev secagent audit          # ledger, live roles and CloudTrail
uv run --no-dev secagent verify-live    # compare the model of IAM with AWS's simulator
```

The agent runs only when you ask. Its code runs on Bedrock AgentCore Runtime, which starts a small
isolated machine for a conversation and removes it after a minute of silence. The model is OpenAI's
open-weight gpt-oss-120b on Amazon Bedrock, called with the agent's own role, so there is no API key.
That role may call this one model and no other.

**One list of everything.** AWS has no container like an Azure resource group. The closest match is a
tag on every resource, `Project = Security-Agent-Project`, and an AWS Resource Group that lists what
carries it. `Component` and `Clearance` tags say what each thing is. They are labels for people. No
policy reads them, so tagging something never grants access.

### Cost

Everything except the agent is designed to stay at $0 a month, in an account that is not using these
allowances elsewhere:

| Service | Used here | Always free each month |
| --- | --- | --- |
| DynamoDB | 5 tables, 5 read and 5 write units | 25 GB, 25 read and 25 write units (provisioned only) |
| Lambda | a few calls | 1 million requests |
| CloudFront | one page | 1 TB and 10 million requests |
| CloudWatch Logs | a few MB, kept 30 days | 5 GB |
| CloudTrail | event history | 90 days of management events |
| IAM and its simulator | roles, policies | no charge |
| Cognito, with authenticator codes | 1 user | 10,000 users |
| Parameter Store | 1 standard parameter | no charge |
| Resource Groups | 1 group | no charge |
| GitHub Actions | tests and deploys | free for public repositories |

Three things have no permanent free allowance:

- **Bedrock** charges $0.15 per million tokens read and $0.60 per million written for this model in
  us-east-1 (December 2026). The agent re-reads the conversation at each step, so a review should take
  20,000 to 60,000 tokens, which is about one cent or less. This is an estimate until it has run.
- **AgentCore** charges nothing between conversations. While one runs it charges $0.0895 per vCPU-hour
  and $0.00945 per GB-hour, and waiting for the model uses no vCPU. That is far below a cent a review.
- **The S3 buckets** for Terraform state, the page and the agent's code hold about 20 MB, well under a
  cent a month.

CloudFront also has a $0 flat-rate plan that can never bill for extra traffic. Terraform cannot switch it
on yet, but the setup follows its rules, so you can choose it in the CloudFront console.

AWS can change these terms, so Terraform also creates a budget that emails you once spending passes
25 cents in a month. Left out because they cost money:
customer-managed KMS keys, CloudTrail data events and IAM Access Analyzer custom checks. DynamoDB does not write access logs to
CloudWatch itself, so each Lambda logs its own attempts.

## Known limits

- The agent on AgentCore, the calls to Bedrock and the Cognito sign-in have been tested only against a simulated AWS account so
  far.
- What the agent says in the chat is written by a model and can be wrong. The table, the proposal and the
  history on the page do not depend on it.
- A plan shaped by a planted instruction can reach you, and nothing but you stops it. Read the changes and
  their labels, not the explanation.
- The page's server and files are trusted. Someone who could change them could approve in your name or show
  you a false screen, [within these limits](#if-the-pages-server-were-hijacked).
- A fake copy of the sign-in page could trick you into typing your password and a code, and use both within
  seconds. An authenticator code does not stop that. Check the address before you sign in.
- Signing out clears the page. The token itself stays valid until its hour is up, so removing a user can
  take that long to have full effect.
- The audit can compare a change with its approval for a week. After that only the history shows who
  approved it.
- Whether the agent mentions that a request goes against the access chart is up to the model. The labels on
  the plan do not depend on it.
- Whoever can merge to `main` and approve the run controls the code that is deployed, including the
  applier. The boundaries still cap what that code can reach.
- An AWS administrator can change anything. `audit` is there to make that visible.
- The applier and reset roles can write to the ledger table, so if hijacked they could damage history.
  None of them can write an approval, so the audit would show a made-up change for a week.
