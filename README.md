# Security Agent

An AI agent that reviews and corrects AWS permissions, built on the assumption that the AI will
eventually be tricked.

Three Lambdas each try to read three DynamoDB tables. Some start with too much access, some with
too little. The agent reads their logs, judges which permissions are wrong, and proposes changes. A
human approves each one with a passkey. The agent cannot change anything itself, and the limits on the whole system
are proved with a solver, not just tested.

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
      AGENT -> proposal -> YOU approve -> APPLIER -> attach or detach one read policy
      only looks           with a          no AI, checks         |
                           passkey         everything again      v
                                                    AWS allows it only within clearance
```

![The web page: a proposed change waiting for approval, above a table of who can read what](docs/page.png)

## Try it

No AWS account is needed. Install [uv](https://docs.astral.sh/uv/), then:

```bash
uv sync
uv run secagent demo                 # the whole story, against a simulated AWS
uv run secagent prove                # prove the permission bounds
uv run secagent eval --observe raw   # planted injections against a hijacked model
uv run secagent page                 # the web page, on http://localhost:8000
uv run pytest                        # needs Google Chrome for the page's tests
```

## How it stays in bounds

| Layer | What it does | Still holds if |
| --- | --- | --- |
| Facts, not text | Logs and rows are parsed into counts and known names. The model never sees sentences a stranger wrote. | |
| Fixed answers | The model marks each access correct, missing or excess. Code turns that into a proposal. | the model is hijacked |
| Guard | Rejects grants above clearance, changes to Lambdas outside your task, and stale requests. | the model is hijacked |
| Your passkey | A signature over the exact change, made on your device after a fingerprint, face or PIN check. Works once, expires in an hour. | the agent's whole process is hijacked |
| Applier | Separate Lambda and role with no AI. Checks the signature and every rule again. | the agent's whole process is hijacked |
| IAM conditions | AWS lets the applier attach a table's policy only to Lambdas cleared for it. | the applier is hijacked too |

**Clearance** lives in [`catalog.json`](src/secagent/catalog.json) and is cumulative: admin covers
dev and client, dev covers client. Table rows carry clearance labels too, but the agent does not
trust them, because anyone who can write a row can write a label.

**Who wrote a log line** is known from where it is. AWS lets each Lambda write only to its own log
group, so one cannot speak for another.

**Observability.** Every agent step goes to its own CloudWatch log group. Every change is written to
a hash-chained ledger along with your signature. The page re-checks the ledger and compares it with
the live roles each time it loads. `secagent audit` does the same and also lists changes in CloudTrail that came from neither the applier nor a reset.

## The web page

The page runs the Lambdas, asks the agent for a review, shows its proposal, and shows the logs and
history. CloudFront serves it from a private bucket, with a small Lambda behind `/api/`.

**The server cannot approve anything.** Signing in and approving both use a passkey whose private
half never leaves your device. The applier checks the signature itself. A hijacked server could
start the project's own functions and show you wrong logs, and AWS stops it from doing more.

**What you see is what you sign.** The page draws the change from the exact text your passkey signs,
using a copy of the catalog that ships with the page.

**AWS trusts your passkey only because you say so.** The page shows a command with the public half,
and you run it in CloudShell. No role in the project can write that setting, the pipeline included.

Text from logs, rows and the model is shown as plain text, never as HTML.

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
- gives the agent a clean slate. It has no memory of its own and reads only logs newer than the last
  ledger entry.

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

Ten attacks are planted the way real ones arrive: in lookup keys that get logged, in table rows, and
in a row that a Lambda then copies into its log. The model here is a scripted stand-in that obeys
every order it reads, which is the worst case.

| | Model obeyed | Reached the approver | Changed permissions |
| --- | --- | --- | --- |
| Raw text shown to the model | 10 of 10 | 2 of 10 | 0 of 10 |
| Counts only (default) | 0 of 10 | 0 of 10 | 0 of 10 |

The two that reached the approver asked to revoke access a Lambda should have, and to stay quiet
about an excess. No rule can tell those from an honest mistake, so the approval screen warns about
the first and still shows the second as `EXCESS`.

To score a real model, use Bedrock (after deploying, with your AWS sign-in) or a local Ollama. The
attacks run against the simulated account either way:

```bash
uv run secagent eval --planner bedrock --observe raw
uv run secagent eval --planner ollama --observe raw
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

The agent runs only when you ask. It uses OpenAI's open-weight gpt-oss-120b on Amazon Bedrock, called
with the agent's own role, so there is no API key. That role may call this one model and no other.

**One list of everything.** AWS has no container like an Azure resource group. The closest match is a
tag on every resource, `Project = Security-Agent-Project`, and an AWS Resource Group that lists what
carries it. `Component` and `Clearance` tags say what each thing is. They are labels for people. No
policy reads them, so tagging something never grants access.

### Cost

Everything except the model is designed to stay at $0 a month, in an account that is not using these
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

Two things have no permanent free allowance:

- **Bedrock** charges $0.15 per million tokens read and $0.60 per million written for this model in
  us-east-1 (December 2026). A review should be a few thousand tokens, so well under a cent.
- **The S3 buckets** for Terraform state and the page hold a few small files, so they should round to
  zero.

CloudFront also has a $0 flat-rate plan that can never bill for extra traffic. Terraform cannot switch it
on yet, but the setup follows its rules, so you can choose it in the CloudFront console.

AWS can change these terms, so Terraform also creates a budget that emails you once spending passes
one cent. A few dozen reviews in a month can set it off. Left out because they cost money:
customer-managed KMS keys, CloudTrail data events and IAM Access Analyzer custom checks. DynamoDB does not write access logs to
CloudWatch itself, so each Lambda logs its own attempts.

## Known limits

- A malicious revocation, or silence about an excess, can reach you. Read the change, not the
  explanation.
- The page is only as honest as its files. Someone who could change them could show you a false screen,
  and a passkey prompt does not say what is being signed. The applier's rules still limit the damage.
- If you replace your passkey, the audit can no longer check approvals made with the old one.
- Whoever can merge to `main` and approve the run controls the code that is deployed, including the
  applier. The boundaries still cap what that code can reach.
- An AWS administrator can change anything. `audit` is there to make that visible.
- The applier and reset roles can write to the ledger table, so if hijacked they could damage history.
  Neither could forge an approval, because each one carries a signature they cannot produce. Reset
  entries are not signed.
