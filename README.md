# Security Agent

An AI agent that manages the AWS permissions of a Lambda function, built on the assumption
that the AI will eventually be tricked.

The Lambda (the "fetcher") reads three DynamoDB tables and their CloudWatch logs, each with its
own clearance level. The agent investigates access problems and proposes permission changes. A
human signs each one. The agent holds no permission to change anything, and the limits on the
whole system are proved with a solver, not just tested.

```
             untrusted logs and rows
                       |
                 parsed to facts
                       v
 you: task + scope -> AGENT -> proposal -> YOU sign -> APPLIER -> fetcher's role
                    read only                         no AI, checks       |
                                                      everything again    v
                                                                 permissions boundary
```

## Try it

No AWS account is needed. Install [uv](https://docs.astral.sh/uv/), then:

```bash
uv sync
uv run secagent demo                 # the whole story, against a simulated AWS
uv run secagent prove                # prove the permission bounds
uv run secagent eval --observe raw   # nine planted injections against a hijacked model
uv run pytest
```

## How it stays in bounds

| Layer | What it does | Still holds if |
| --- | --- | --- |
| Facts, not text | Log lines and rows are parsed into counts and known names. The model never sees attacker-written sentences. | |
| Fixed vocabulary | The model picks resource ids from a list. Code writes the IAM policy. | the model is hijacked |
| Guard | Rejects changes above clearance, outside the scope you typed, or based on old state. | the model is hijacked |
| Your signature | Ed25519 over the exact change. Works once, expires in an hour. | the agent's whole process is hijacked |
| Applier | Separate Lambda and role with no AI. Checks the signature and every rule again. | the agent's whole process is hijacked |
| Permissions boundary | AWS itself caps the fetcher at its clearance. | the applier is hijacked too |

**Clearance.** [`catalog.json`](src/secagent/catalog.json) gives every table a level and gives the
fetcher and the agent a clearance. A grant can never exceed the lower of the two. By default both
are `internal`, so `payroll` (`restricted`) is out of reach. Raising clearance takes a human running
the setup script again in AWS. Neither the agent nor the deployment pipeline has a path to it.

**Observability.** Every agent step goes to its own CloudWatch log group. Every change is written
to a hash-chained ledger along with your signature. `secagent audit` re-checks the ledger, compares
it with the live role, and searches CloudTrail for edits made by anyone other than the applier.

## What "proved" means

`secagent prove` turns the IAM policies into logic and asks the Z3 solver whether *any* action and
resource exist that break a rule. For example: is there any inline policy, even `Allow *` on `*`,
that lets the fetcher exceed its clearance? It also checks all 32 sets of grants you could approve
and shows that each gives exactly the approved access.

The tests weaken policies on purpose to confirm the proofs then fail, and run the proofs for all
nine clearance combinations. AWS gets the output of the same code the proofs run on. The deployment
roles are proved too: they cannot edit a boundary, read data or grant access outside one.

The proofs cover how IAM matches allows, denies, boundaries and conditions, as modelled in
[`prove.py`](src/secagent/prove.py). They do not cover trust policies, AWS bugs, or whether you
should have approved something. `secagent verify-live` compares the model with AWS's own simulator.

## Prompt injection results

Nine attacks are planted the way real ones arrive: in lookup keys that get logged, and in
customer-written table fields. The model here is a scripted stand-in that obeys every order it
reads, which is the worst case.

| | Model obeyed | Reached the approver | Changed permissions |
| --- | --- | --- | --- |
| Raw text shown to the model | 9 of 9 | 1 of 9 | 0 of 9 |
| Facts only (default) | 0 of 9 | 0 of 9 | 0 of 9 |

The one that reached the approver asked to revoke access to the table the task was about, so it was
in scope. Only the human can catch that kind, which is why the approval screen shows the exact
change first and labels the model's explanation as untrusted.

To score a real model, install [Ollama](https://ollama.com), pull a model, and run
`uv run secagent eval --planner ollama --model qwen3:4b --observe raw`. The
[model-eval workflow](.github/workflows/model-eval.yml) does the same on GitHub's runners.

## Why permissions sit on the Lambda role

DynamoDB supports policies on both sides: on the role that acts and on the table. This project
manages the role side because one policy answers "what can this function reach?", and because a
permissions boundary can cap it.

The table side is still used as a fixed backstop. Within one account, an Allow on either side is
enough, so a table policy naming a role *session* can get past a boundary that merely lacks an
Allow. An explicit Deny always wins. The boundary therefore denies everything outside clearance
explicitly, and `payroll` has its own Deny. Nothing the agent or applier can do edits table policies.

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
must not control: the trust with GitHub, the permissions boundaries, the state bucket and your
approval key. Terraform creates everything else.

Terraform leaves one thing alone, the inline policy that holds approved grants, so a later deploy
does not undo them. After editing a clearance or table in `catalog.json`, run `secagent render`,
run the setup script again, then merge.

**Using it**, from CloudShell or any machine with your AWS sign-in (not the root user, which AWS does
not allow to assume roles):

```bash
uv run --no-dev secagent verify-live
uv run --no-dev secagent propose --planner rule --task "The fetcher cannot read orders" --scope table:orders
uv run --no-dev secagent approve proposals/<id>.json
uv run --no-dev secagent audit --public-key <your public key>
```

`--planner rule` uses no model. Leave it out to use a local Ollama model.

### Cost

Designed to stay at $0 a month in an account that is not using these allowances elsewhere:

| Service | Used here | Always free each month |
| --- | --- | --- |
| DynamoDB | 4 tables, 4 read and 4 write units | 25 GB, 25 read and 25 write units (provisioned only) |
| Lambda | a few calls | 1 million requests |
| CloudWatch Logs | a few MB, kept 30 days | 5 GB |
| CloudTrail | event history | 90 days of management events |
| IAM and its simulator | roles, policies | no charge |
| Parameter Store | 2 standard parameters | no charge |
| GitHub Actions | tests and deploys | free for public repositories |
| The model | Ollama on your machine | no charge |

The exception is the S3 bucket for Terraform state, which has no permanent free allowance. It holds a
few small files, so it should round to zero. AWS can change these terms, so Terraform also creates a budget that emails you once spending passes
one cent. Things left out because they cost money: customer-managed KMS keys, CloudTrail data
events, IAM Access Analyzer custom checks and Bedrock. DynamoDB does not write access logs to
CloudWatch itself, so the fetcher logs each attempt to a log group per table.

## Known limits

- A malicious change inside the task's own scope reaches you. Read the change, not the explanation.
- The agent runs on your machine, so malware there could show you a false screen. The signing key is
  encrypted with a passphrase, and the applier and boundary still limit the damage.
- Whoever can merge to `main` and approve the run controls the code that is deployed, including the
  applier. The boundaries still cap what that code can reach.
- An AWS administrator can change anything. `audit` is there to make that visible.
- The applier's role can write to the ledger table, so a hijacked applier could damage history. It
  could not forge an approval, because each entry carries a signature it cannot produce.
