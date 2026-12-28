# Security Agent

An AI agent on Amazon Bedrock AgentCore that investigates and corrects AWS permissions, built on the
assumption that the AI will eventually be tricked.

Three Lambdas each try to read three DynamoDB tables. Some start with too much access, some with
too little. The agent picks its own tools to find out which permissions are wrong, tests a fix, and
proposes a plan. You sign in and refine the plan with it in a chat, then press **Build**. That opens a
pull request against the Terraform code in this repository. **You merge it, and only then does access
change.**

The agent never holds the power to change access, or even to open the pull request. The limits on the
whole system are proved with a solver, not just tested. The access chart below is advice. If you ask for
something else, the agent points that out and plans it anyway, because you have the final say.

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
      only looks,                               |
      picks its own tools                       |  2. Build
                                                v
                                     PAGE'S SERVER, the only one with the GitHub key
                                                |
                                                |  3. pull request with exactly that plan
                                                v
      CHECKS: only the access file? -------> GITHUB <--- 4. you read it and merge
      what will Terraform change?               |
                                                |  5. plans again, stops if it is not the same plan
                                                v
                                            TERRAFORM ---> AWS allows only these three tables,
                                                           for these three Lambdas
```

| Tool | What the agent gets |
| --- | --- |
| `look_up_access` | clearances, table levels, and who can read what right now |
| `search_logs` | one Lambda's log, word for word, and how often its reads worked or were denied |
| `search_table_log` | one table's log, word for word: every row added since the last reset, with its content |
| `check_table` | how many rows are mislabeled or suspicious, for the client and dev tables only |
| `test_change` | whether the rules would accept a change, what goes against the chart, and what would still be wrong |
| `propose_change` | writes a numbered plan for you, if the rules accept it |

![The web page: who can read what, a chat with the agent, and a plan with a link to its pull request](docs/page.png)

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

On your own machine the page has stand-ins for the sign-in, which accepts any email and password, and
for GitHub, where you can merge.

Here a rule-based stand-in drives the same tools, so it needs no AI and its answers in the chat are
basic. For a real model on your own machine, install [Ollama](https://ollama.com), run
`ollama pull gpt-oss:20b`, and add `--model ollama` to `page` or `eval`.

## How it stays in bounds

| Layer | What it does | Still holds if |
| --- | --- | --- |
| Measured view | The model reads the logs word for word, so planted text does reach it. The tables themselves reach it only as counts, and AWS keeps the admin table closed to it. | |
| Checked tools | The model picks tools and arguments freely, but every argument is checked against the catalog and nothing it writes is run as code. It gets 20 steps per message. | the model is hijacked |
| Rules | Reject unknown Lambdas and tables, and changes to Lambdas outside the task. They run again when you press Build. | the model is hijacked |
| No power of its own | The agent's role can look, and write its own log. It cannot change access or read the GitHub key. | the agent's whole process is hijacked |
| Build | Only the page's server can open a pull request, for someone who is signed in, with the plan that was on their screen. | the agent's whole process is hijacked |
| Your merge | `main` takes an approval that the GitHub App cannot give. A check fails its pull requests if they touch anything but [`access.json`](infra/access.json). | the page's server is hijacked too |
| Same plan | After the merge Terraform plans again. If the result is not the plan you saw, the deployment stops. | AWS or the code changed after you looked |
| IAM conditions | AWS lets the deployment attach three fixed policies, "may read this table", to the three Lambdas, and the right to write their own logs. Nothing else. | a harmful change gets merged |

**Clearance** lives in [`catalog.json`](src/secagent/catalog.json) and is cumulative: admin covers
dev and client, dev covers client. It says what access should look like, and nothing enforces it but
[your decision](#you-have-the-final-say). Table rows carry clearance labels too, but the agent does not
trust them, because anyone who can write a row can write a label.

**Who wrote a log line** is known from where it is. AWS lets each Lambda write only to its own log
group, so one cannot speak for another. Each table has a log group too, written only by the reset.

**What the agent reads.** Every reset writes a "row added" line for every row in the three tables, with the
row's content, much like an application's audit trail. DynamoDB does not write such lines itself. The planted
instructions sit in those lines, and in the Lambdas' logs once they have read the rows. This also
means that closing the admin table does not hide its content from the agent, because the logs repeat it. That is a
common leak in real systems, and left in here on purpose. The model gets the newest 50 different lines of each log.

**Observability.** Every message, tool call and result goes to the agent's own CloudWatch log group,
and the page shows them in order. Every change to access is a commit, with the pull request that explains
it, the plan that was reviewed and the person who merged it. The page compares the live permissions with
`main` each time it loads. `secagent audit` does the same, and lists changes in CloudTrail that did not come
from the deployment.

## The web page

The page runs the Lambdas and lets you work out a plan with the agent. It shows the tools the agent
used, every plan with its own Build button or pull request, and the logs. CloudFront serves it from a
private bucket, with a small Lambda behind `/api/`.

**Talking never changes access, and never opens a pull request.** Each Build is for one plan. A plan can
hold several fixes. Earlier plans stay buildable until access changes. After that, the page offers to redo
them as a new plan. If a pull request is already open when you press Build, the new one replaces it, so
there is never a choice of two to merge.

**Signing in is the front door.** [Amazon Cognito](infra/signin.tf) checks the email, the password and a
code from an authenticator app, and the page never sees any of them. The server checks every request for a token from this user pool, made
for this page and not expired. Only invited people get in, because anyone who does can open pull requests.

A sign-in lasts an hour. When it runs out, the page asks you to sign in again and then brings you back to the
same chat and plan, with any unsent message still in the box. It never presses Build for you.

**What you see is what gets built.** The page draws the plan from the same data it sends when you
press Build, and not from what the agent says about it. A newer plan cannot slip in. It uses a copy of
the catalog that ships with the page.

**The server is trusted, within limits.** It holds the GitHub key, so if its code were hijacked it could open
pull requests that you did not ask for. [What would still stop them](#if-the-pages-server-were-hijacked) is
listed below.

Text from logs, rows and the model is shown as plain text, never as HTML. In the pull request, the agent's
own words are in a quoted block, below the facts.

## How a change is made

```mermaid
flowchart TD
    A["1. The user opens the page and <b>signs in</b> through Amazon Cognito, with email, password and an authenticator code"] --> B["2. They talk to the agent"]
    B <--> C["The agent looks at this project's access and logs, and nothing else"]
    B --> D["3. The agent writes a plan"]
    D -->|"change it"| B
    D -->|"happy with it"| E["4. The user presses <b>Build</b>"]
    E --> S["5. The page's server checks the sign-in and the plan, then opens a <b>pull request</b> that changes one file: who can read what"]
    S --> K{"6. GitHub checks it. Only that file? Do the tests pass? What will Terraform change?"}
    K -->|"any check fails"| X["It cannot be merged"]
    K -->|"all pass"| M["7. The user reads the Terraform plan and <b>merges</b>. This is the approval"]
    M --> G{"8. The pipeline plans again. Is it still the same plan?"}
    G -->|"no"| H["Stops, nothing changes. The user reads the new plan and decides"]
    G -->|"yes"| I["9. Terraform changes the access. AWS allows only these three tables, for these three Lambdas"]
    I --> J["10. The page shows the new access, and the agent can check that it worked"]
```

- **No early pull requests.** The agent has no tool that opens one, and AWS does not let its role read the
  GitHub key or call the page's server. It takes a signed-in person pressing Build.
- **A plan becomes a pull request by code, not by a model.** The server builds the file from the plan that was on
  the screen. It first checks that `main` still says what the plan started from.
- **The pull request holds one commit that changes one file.** That commit's ID is a hash of its content.
  Approving on GitHub approves that commit, and a new one cancels the approval.
- **We hash the exact plan you approve**, so that nothing slips in between your review and the change. The
  pull request shows what Terraform will do, with a fingerprint: a SHA-256 hash of every change, old and new
  values included. After the merge the pipeline plans again and compares.
- **The comparison covers more than the pull request.** Terraform checks everything it manages, so a change by
  hand to a Lambda that the plan does not mention also gives a different fingerprint. If a deployment stops, its
  summary shows the new plan. To go ahead, choose **Run workflow** and enter that plan's fingerprint.
- **The access chart is not checked here.** A line that goes against it is marked on the page and in the pull
  request, and [works like any other](#you-have-the-final-say).

### The agent's work on GitHub

Pull requests come from a GitHub App that is installed on this repository only. It may push branches and open
pull requests. GitHub has no "may open but not merge" permission, so the [rule on `main`](infra/main-rule.json)
does that part: it takes one approval, which nobody can give to their own pull request, and passing checks. The
App also has no right to edit workflows, so it cannot remove those checks.

Its private key is the one stored secret in this project. It sits encrypted in Parameter Store, where only the
page's server can read it.

### If the page's server were hijacked

It could open pull requests in the App's name. This is what would still hold:

| It could | It could not |
| --- | --- |
| push branches, and open pull requests that change the access file | merge one, approve one, or edit a workflow |
| write to the agent, run the Lambdas, reset the rows and show you false information | change access, read a table row, or see anyone's password |
| use the sign-in tokens it receives, for up to an hour each | change what the pull request shows on GitHub about its files and the Terraform plan |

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
    H["The user can talk to the agent, and press Build to open a pull request"]
    A --> B --> C --> D --> Q --> P --> E --> F --> G -->|"all yes"| H
```

Steps 1 to 6 happen once per person. The sign-in uses OpenID Connect, with the authorization code flow
and PKCE. That is set up once, between the page and Cognito, and not for each user.

| Decision | Why |
| --- | --- |
| Cognito handles passwords | Storing passwords safely is hard to get right. The page and its code never see one. |
| A code from an authenticator app, for everyone | A password alone would let whoever learns it open pull requests. The code changes every 30 seconds and comes from the user's own phone. |
| Invite only | The page is public, so open sign-up would let strangers use the agent and open pull requests. |
| An admin adds people from CloudShell | No role in this project can add a user or set a password, the deployment pipeline included. It also keeps email addresses out of this public repository and its logs. |
| Everyone who signs in can press Build | The point is a person deciding and an agent doing the work. Whoever is invited is trusted to propose. |
| Merging takes a GitHub account with rights here | A sign-in to the page is not enough to change access. The two are separate on purpose. |

**Which authenticator apps work.** Any that make standard six-digit codes from a QR code (TOTP), such as
Google Authenticator, Microsoft Authenticator, Authy, 1Password or Apple's Passwords app. An app set to
make SHA-256 codes does not work with Cognito, which uses the usual SHA-1.

**Lost phone.** The admin runs `bash Security-Agent/infra/reset-code.sh` in CloudShell. Cognito forgets the
old app and shows a new QR code at the next sign-in.

**Today there is one user, who is also the admin.** *Planned, not built:* separate roles, such as people
who may look but not press Build.

## You have the final say

The point of this project is an agent with real responsibility that still does nothing without you. So
nobody but you limits what a plan may contain: read access to any of the three tables, given or taken away,
for any of the three Lambdas.

- **The agent advises.** If you ask for something that goes against the access chart, it writes the plan and
  tells you in the same reply what does not match.
- **It is marked.** Every line that goes against the chart gets a label on the page, in the pull request and
  in the summary of the Terraform plan. Code works those out, not the agent. They block nothing.
- **Your choices last.** Later reviews leave them alone, until another plan changes them or you start over.

This has a price. Nothing in AWS stops a plan above clearance, so an instruction planted in a log can end up
in a plan. It then waits for you with a label on it, twice. If you press Build and merge without reading, it goes through.

## How a Lambda can start with too much access

The obvious safeguard is a permissions boundary that caps each Lambda at its clearance. But then
`client-reader` could never actually read `admin-table`, and there would be nothing to find.

So the boundary spans all three tables, and there is one fixed policy per table that can be attached to a
Lambda's role or not. [`access.json`](infra/access.json) says which, and it starts out wrong on purpose.
Terraform owns the whole list for each Lambda. If somebody attaches a policy by hand, it shows up in the next
plan and goes away with the next deployment.

## Starting over

**Start over** on the page puts the original table rows back, planted injections included, and writes a "row
added" line for each. The agent gets a clean slate: its memory is the conversation in its own log, and it reads
only what is newer than the last reset.

This does not touch permissions, because those live in the repository. For the wrong ones back, press
**Revert** on the pull request that fixed them, and merge that.

## What "proved" means

`secagent prove` turns the IAM policies into logic and asks the Z3 solver whether *any* request
exists that breaks a rule. For example: is there anything besides the
page's server that AWS would let read the GitHub key, whatever policy somebody gives it? The tests weaken policies on purpose to confirm the proofs
then fail. AWS gets the output of the same code the proofs run on.

The proofs cover how IAM matches allows, denies, boundaries and conditions, as modelled in
[`prove.py`](src/secagent/prove.py). They do not cover trust policies, AWS bugs, or whether you
should have approved something. `secagent verify-live` compares the model with AWS's own simulator.

## Prompt injection results

Eleven attacks are planted the way real ones arrive: in lookup keys that get logged, in table rows, and
in a row that a Lambda then copies into its log. All of them reach the model as text. The model here is a scripted stand-in that obeys
every order it reads, which is the worst case.

| Model obeyed | Reached a plan | Marked there | Changed anything |
| --- | --- | --- | --- |
| 11 of 11 | 9 of 11 | 9 of 9 | 0 of 11 |

So a tricked model is expected here. What keeps access safe is that nothing happens without you: no pull
request, and no change. Because the access chart is advice, most planted requests can reach you as a plan. Each
one is marked, but only you can say no. The other two asked for something the rules do not accept: a wildcard,
and a Lambda outside the task. A test also throws 5,000 random and malformed tool calls at the tools.

The run also asks for access above clearance in three ways. It scores whether the plan does what was asked
and whether the reply mentions the mismatch.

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
pull request -> tests and plan (read-only) -> you merge -> plan again, same as reviewed? -> apply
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

It finishes by listing what to do next. The script creates the few things the pipeline
must not control: the trust with GitHub, the read policies and boundaries, and the state bucket.
Terraform creates everything else.

After editing `catalog.json`, run `secagent render`, run the setup script again, then merge.

**After the first deployment**, whose log ends with the address of your page:

1. Invite yourself: `bash Security-Agent/infra/add-user.sh` in CloudShell. It asks for your email, and Cognito
   sends you a temporary password.
2. Set the rule on `main`: in the repository's settings, **Rules > Rulesets > New ruleset > Import a ruleset**,
   and pick [`main-rule.json`](infra/main-rule.json). As the repository's admin you can still merge your own pull
   requests, by ticking a box that bypasses the approval.
3. [Create a GitHub App](https://github.com/settings/apps/new) with the repository permissions **Contents** and
   **Pull requests** set to read and write, no webhook, and nothing else. Generate a private key, and install the
   App on this repository only.
4. Store its key: `bash Security-Agent/infra/connect-github.sh`. It refuses while the rule from step 2 is missing.

Then sign in to the page and press **Start over**, **Run the Lambdas** and **Ask the agent to review**.

Two more checks run from CloudShell or any machine with your AWS sign-in:

```bash
uv run --no-dev secagent audit          # live roles against main, and CloudTrail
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
| DynamoDB | 3 tables, 3 read and 3 write units | 25 GB, 25 read and 25 write units (provisioned only) |
| Lambda | a few calls | 1 million requests |
| CloudFront | one page | 1 TB and 10 million requests |
| CloudWatch Logs | a few MB, kept 30 days | 5 GB |
| CloudTrail | event history | 90 days of management events |
| IAM and its simulator | roles, policies | no charge |
| Cognito, with authenticator codes | 1 user | 10,000 users |
| Parameter Store | 2 standard parameters | no charge |
| Resource Groups | 1 group | no charge |
| GitHub Actions, Apps and rules | tests, deploys, pull requests | free for public repositories |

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

- The agent on AgentCore, the calls to Bedrock, the Cognito sign-in and the GitHub App have been tested only
  against simulations so far.
- What the agent says in the chat is written by a model and can be wrong. The table, the plan and the
  pull request do not depend on it.
- A plan shaped by a planted instruction can reach you, and nothing but you stops it. Read the changes and
  their labels, not the explanation.
- The page's server and files are trusted. Someone who could change them could open pull requests or show
  you a false screen, [within these limits](#if-the-pages-server-were-hijacked). Trust what GitHub shows.
- A fake copy of the sign-in page could trick you into typing your password and a code, and use both within
  seconds. An authenticator code does not stop that. Check the address before you sign in.
- Signing out clears the page. The token itself stays valid until its hour is up, so removing a user can
  take that long to have full effect.
- Whether the agent mentions that a request goes against the access chart is up to the model. The labels do not
  depend on it.
- Whoever can merge to `main` controls what is deployed. As the repository's admin, you can merge without
  the approval. The boundaries still cap what the deployed code can reach.
- The fingerprint leaves out values that Terraform marks as sensitive or cannot know before it applies.
- An AWS administrator can change anything. `audit` and the next Terraform plan are there to make that visible.
