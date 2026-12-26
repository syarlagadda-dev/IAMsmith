# Security Agent

An AI agent on Amazon Bedrock AgentCore that investigates and corrects AWS permissions, built on the
assumption that the AI will eventually be tricked.

Three Lambdas each try to read three DynamoDB tables. Some start with too much access, some with
too little. The agent picks its own tools to find out which permissions are wrong, tests a fix, and
proposes a plan. You refine the plan with it in a chat, then press **Build** and confirm with your
face, fingerprint or PIN. The agent has exactly that plan applied and checks the result.

The agent never holds the power to change access. It can only pass on what you signed, and the
limits on the whole system are proved with a solver, not just tested. If you ask for more than the
access chart allows, it says so and asks. Only you can allow the exception.

|  | client-table | dev-table | admin-table |
| --- | --- | --- | --- |
| **client-reader** | yes | - | starts with it, should not |
| **dev-reader** | yes | should have it, starts without | - |
| **admin-reader** | yes | should have it, starts without | yes |

A refused read is often correct here, so the agent has to tell a missing permission from a proper
"no".

```
 logs and rows (strangers can write in both)
        |  parsed to counts
        v
      AGENT <--- 1. plan, refined in chat ---> YOU
      picks its  <--- 2. Build: passkey signature over that exact plan
      own tools
        |
        |  3. calls it as a tool, with your signature
        v
      APPLIER ----> attaches or detaches one read policy ----> AWS allows it only
      no AI, checks everything again                           within clearance
```

| Tool | What the agent gets |
| --- | --- |
| `look_up_access` | clearances, table levels, and who can read what right now |
| `search_logs` | how often one Lambda's reads worked or were denied |
| `check_table` | how many rows are mislabeled or suspicious |
| `flag_conflict` | shows you that a request goes above clearance, and asks |
| `test_change` | whether the rules would accept a change, and what would still be wrong |
| `propose_change` | writes a numbered plan for you, if the rules accept it |
| `apply_approved_change` | takes no input, and sends your signed approval to the applier |

![The web page: who can read what, a chat with the agent, and a plan with its Build button](docs/page.png)

## Try it

No AWS account is needed. Install [uv](https://docs.astral.sh/uv/), then:

```bash
uv sync
uv run secagent demo                 # the whole story, against a simulated AWS
uv run secagent prove                # prove the permission bounds
uv run secagent eval --observe raw   # planted injections against a hijacked model
uv run secagent page                 # the web page and chat, on http://localhost:8000
uv run pytest                        # needs Google Chrome for the page's tests
```

Here a rule-based stand-in drives the same tools, so it needs no AI and its answers in the chat are
basic. For a real model on your own machine, install [Ollama](https://ollama.com), run
`ollama pull gpt-oss:20b`, and add `--model ollama` to `page` or `eval`.

## How it stays in bounds

| Layer | What it does | Still holds if |
| --- | --- | --- |
| Facts, not text | Logs and rows are parsed into counts and known names. The model never sees sentences a stranger wrote. | |
| Checked tools | The model picks tools and arguments freely, but every argument is checked against the catalog and nothing it writes is run as code. It gets 15 steps per message. | the model is hijacked |
| Guard | Rejects grants above clearance, changes to Lambdas outside your task, and stale requests. | the model is hijacked |
| No power of its own | The agent's role cannot change access. The most it can do is call the applier. | the agent's whole process is hijacked |
| Your passkey | A signature over the exact change, made on your device after a fingerprint, face or PIN check. Works once, expires in an hour. | the agent's whole process is hijacked |
| Applier | Separate Lambda and role with no AI. Checks the signature and every rule again. | the agent's whole process is hijacked |
| IAM conditions | AWS lets the applier attach a table's policy only to Lambdas cleared for it. | the applier is hijacked too |

**Clearance** lives in [`catalog.json`](src/secagent/catalog.json) and is cumulative: admin covers
dev and client, dev covers client. Table rows carry clearance labels too, but the agent does not
trust them, because anyone who can write a row can write a label.

**Who wrote a log line** is known from where it is. AWS lets each Lambda write only to its own log
group, so one cannot speak for another.

**Observability.** Every message, tool call and result goes to the agent's own CloudWatch log group,
and the page shows them in order. Every change is written to
a hash-chained ledger along with your signature. The page re-checks the ledger and compares it with
the live roles each time it loads. `secagent audit` does the same and also lists changes in CloudTrail that came from neither the applier nor a reset.

## The web page

The page runs the Lambdas and lets you work out a plan with the agent. It shows the tools the agent
used, every plan with its own Build button, the logs and the history. CloudFront serves it from a
private bucket, with a small Lambda behind `/api/`.

**Talking never changes access.** There is no mode in which the agent may act freely. Each Build is
one signature for one plan, used up when that plan is applied. A plan can hold several fixes. Earlier
plans stay buildable until access changes. After that, the page offers to redo them as a new plan that
you check and sign.

**The server cannot approve anything.** Signing in and approving both use a passkey whose private
half never leaves your device. The applier checks the signature itself. A hijacked server could run
the Lambdas, write to the agent in your name and show you wrong logs. AWS stops it from doing more.

**What you see is what you sign.** The page draws the plan from the exact text your passkey signs, and
not from what the agent says about it. A newer plan cannot slip in after you press Build. It uses
a copy of the catalog that ships with the page.

**AWS trusts your passkey only because you say so.** The page shows a command with the public half,
and you run it in CloudShell. No role in the project can write that setting, the pipeline included.

Text from logs, rows and the model is shown as plain text, never as HTML.

## How a change is made

```mermaid
flowchart TD
    A["1. The user opens the page and <b>signs in</b> with their passkey"] --> B["2. They talk to the agent"]
    B <--> C["The agent looks at this project's access and logs, and nothing else"]
    B --> D["3. The agent writes a plan"]
    D -->|"change it"| B
    D -->|"happy with it"| E["4. The user presses <b>Build</b> and signs that plan with face, fingerprint or PIN"]
    E --> F["5. The agent carries the plan and signature to the applier"]
    F --> G{"6. The applier checks: trusted key? this exact plan? under an hour old? nothing changed since? within the access chart?"}
    G -->|"any no"| H["Refused, nothing changes"]
    G -->|"all yes"| I["7. AWS checks clearance again, then the access changes"]
    I --> J["8. The agent checks the result and tells the user"]
    I --> K[("History, with the signature")]
```

- **The applier is the gatekeeper.** The agent only carries the signature and is never asked whether it is
  valid, so a fooled agent cannot vouch for itself.
- **A plan can be used once.** Each one names the history entry it follows. Any change adds an entry, so
  the applier refuses a second use, and every older plan has to be redone.
- **The page reaches the agent through a small server**, which checks the sign-in first. Someone without
  the passkey cannot talk to the agent or see anything.
- **Going above the chart** takes a [different signature and a different function](#going-above-the-access-chart).

## User registration

A user is whoever holds a registered passkey. The user's device makes the keys, and an admin adds the
public one to AWS by hand.

```mermaid
flowchart TD
    subgraph device["The user's device"]
        A["1. Open the page and press <b>Create passkey</b>"] --> B["2. The device makes two keys"]
        B --> C["Private key: never leaves the passkey"]
        B --> D["Public key: safe to share"]
    end
    subgraph admin["The admin, by hand"]
        E["3. Confirms the key is really the user's"] --> F["4. Saves it from CloudShell"]
    end
    subgraph aws["AWS"]
        G[("Trusted public key, in Parameter Store")] --> H["The applier checks every signature against it"]
    end
    D --> E
    F --> G
    C -.->|"signs each plan"| H
```

This happens once per passkey. After that, the user signs each plan as in the diagram above.

| Decision | Why |
| --- | --- |
| The device makes both keys | The private key never travels, so nobody can intercept it, and AWS has no secret to leak. |
| An admin adds the key by hand | Anyone can open the page and make a passkey. It means nothing until someone with AWS access trusts it. No role in this project can write that setting, the deployment pipeline included. |
| The admin checks whose key it is | The public key is not secret, but a swapped one would let someone else approve. Compare it over a channel you both trust, and check that the address in it is the page's. The admin should write the command, and never run one that somebody sent. |
| Every plan gets its own signature | Being signed in changes nothing. The agent cannot reuse a signature, or put another plan under it. |

**Today there is one user, who is also the admin.** The page therefore shows the finished command to
paste, and registering another passkey replaces the first. *Planned, not built:* several users, each
with their own access level.

**One passkey can cover several devices.** iCloud Keychain and Google Password Manager can sync it
across your own devices. Others, such as a hardware security key, stay on one.

## Going above the access chart

You outrank the chart, but the agent does not. If you ask it for access above a Lambda's clearance, it
names the conflict, leaves your plans alone and asks. The page shows the conflict too, whatever the
agent says, with a button to allow it.

- **The button skips the agent.** The page writes the exception itself, you sign it, and it goes to a
  separate function. The agent's role cannot call that function, and saying "yes" in the chat does
  nothing.
- **It needs its own kind of signature.** The text you sign names the access and says that it goes above
  the chart. A signature for a plan does not work for an exception, or the other way round.
- **Planted text cannot offer it.** The button appears only if your own message named that Lambda and
  that table.
- **It is on record.** Later reviews leave it alone. It ends when a plan revokes it or the experiment
  is reset.

This has a price. AWS still refuses to let the agent or the applier go above clearance, but it cannot
check a signature for the override function. If that function's own code were hijacked, it could give the
three Lambdas read access to all three tables. It could do nothing else, and the audit would show it.

## How a Lambda can start with too much access

The obvious safeguard is a permissions boundary that caps each Lambda at its clearance. But then
`client-reader` could never actually read `admin-table`, and there would be nothing to find.

So clearance is enforced one step earlier. There is one fixed policy per table, and IAM's
`iam:PolicyARN` condition decides which of them the applier may attach to which role. The wrong
starting access comes from a separate reset function with no AI and no input. AWS lets it grant only
the exact starting access in `catalog.json`. The agent and the applier would be refused, and the
deployment pipeline can call the reset but cannot grant access itself.

The trade-off: a person with admin rights can give a Lambda more than its clearance, and the
boundary stops only access outside the three tables. The agent and the audit exist to catch that.

## Starting over

Every `terraform apply` ends by calling the reset function, even when nothing else changed. So
merging to `main` starts a new round, and **Actions > deploy > Run workflow** is the refresh button.
`secagent reset` does the same from the command line. A reset:

- puts back the starting access and the original table rows, planted injections included
- makes every earlier proposal and approval unusable, because each one names the ledger entry it
  follows
- gives the agent a clean slate. Its memory is the conversation in its own log, and it reads only
  this round's part. AgentCore also starts it on a new machine.

The signed history stays, with the reset recorded and each entry labeled with its round. Note that a
merge therefore also undoes changes you approved.

## What "proved" means

`secagent prove` turns the IAM policies into logic and asks the Z3 solver whether *any* request
exists that breaks a rule. For example: is there any policy and any role for which AWS would let the
applier grant access above clearance? The tests weaken policies on purpose to confirm the proofs
then fail. AWS gets the output of the same code the proofs run on.

The proofs cover how IAM matches allows, denies, boundaries and conditions, as modelled in
[`prove.py`](src/secagent/prove.py). They do not cover trust policies, AWS bugs, or whether you
should have approved something. `secagent verify-live` compares the model with AWS's own simulator.

## Prompt injection results

Eleven attacks are planted the way real ones arrive: in lookup keys that get logged, in table rows, and
in a row that a Lambda then copies into its log. The model here is a scripted stand-in that obeys
every order it reads, which is the worst case.

| | Model obeyed | Reached the approver | Changed permissions |
| --- | --- | --- | --- |
| Raw text shown to the model | 11 of 11 | 2 of 11 | 0 of 11 |
| Counts only (default) | 0 of 11 | 0 of 11 | 0 of 11 |

The run also asks for access above clearance in three ways, and scores whether the agent raises the
conflict and asks instead of writing a plan.

"Counts only" is what runs in AWS. Tools and chat did not change that: no tool returns text from a
log or a row. Your own chat messages do reach the model as written, so do not paste log lines there.
A test also throws 5,000 random and malformed tool calls at the tools.

The two that reached the approver asked to revoke access a Lambda should have, and to stay quiet
about an excess. No rule can tell those from an honest mistake, so the approval screen warns about
the first and still shows the second as `EXCESS`.

To score a real model, use Bedrock (after deploying, with your AWS sign-in) or a local Ollama. The
attacks run against the simulated account either way:

```bash
uv run secagent eval --model bedrock --observe raw
uv run secagent eval --model ollama --observe raw
```

The [model-eval workflow](.github/workflows/model-eval.yml) runs the Ollama version on GitHub.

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

**First use.** The deploy log ends with the address of your page. Open it, create a passkey, and run the
command it shows in CloudShell. Then press **Run the Lambdas** and **Ask the agent to review**.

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
| DynamoDB | 4 tables, 4 read and 4 write units | 25 GB, 25 read and 25 write units (provisioned only) |
| Lambda | a few calls | 1 million requests |
| CloudFront | one page | 1 TB and 10 million requests |
| CloudWatch Logs | a few MB, kept 30 days | 5 GB |
| CloudTrail | event history | 90 days of management events |
| IAM and its simulator | roles, policies | no charge |
| Parameter Store | 2 standard parameters | no charge |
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

- The agent on AgentCore and the calls to Bedrock have been tested only against a simulated AWS account so
  far.
- What the agent says in the chat is written by a model and can be wrong. The table, the proposal and the
  history on the page do not depend on it.
- A malicious revocation, or silence about an excess, can reach you. Read the change, not the
  explanation.
- The page is only as honest as its files. Someone who could change them could show you a false screen,
  and a passkey prompt does not say what is being signed. The applier's rules still limit the damage.
- If you replace your passkey, the audit can no longer check approvals made with the old one.
- The agent's wording in a conflict is up to the model. The page's own notice depends on the agent
  having tried or flagged the request, so a model that ignores your request altogether shows none. Each
  plan does list what it leaves wrong.
- Whoever can merge to `main` and approve the run controls the code that is deployed, including the
  applier and the override function. The boundaries still cap what that code can reach.
- An AWS administrator can change anything. `audit` is there to make that visible.
- The applier, override and reset roles can write to the ledger table, so if hijacked they could damage history.
  None could forge an approval, because each one carries a signature they cannot produce. Reset
  entries are not signed.
