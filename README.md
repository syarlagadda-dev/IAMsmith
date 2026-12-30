# IAMsmith

IAMsmith finds AWS access that looks wrong, works out the fix with you in a chat, and opens it as a pull request.
It is built on the assumption that an AI will eventually be tricked. **Lambdas do the looking, the AI does the
thinking, and you make the decision.**

Three Lambdas each try to read three DynamoDB tables, and every attempt goes into the log of the table it was for. A
collector without AI goes through those logs by fixed rules and emails you what is new. When you ask, an agent
looks into it, tells a missing permission from a proper "no", and writes a plan. You refine it
together, then press **Build**. That opens a pull request that edits the Terraform code, in the repository that manages
the resource. **You merge it, and only then does access change.**

There is no chart of who should have what, because nobody keeps one up to date. What is intended shows in three places
that are used anyway: what a role allows, what a **table's owner denies**, and what **you have confirmed** when asked.
It starts out like this:

|  | client-table | dev-table | admin-table |
| --- | --- | --- | --- |
| **client-reader** | allowed | denied by the owner | role allows it, owner denies it |
| **dev-reader** | allowed | nobody allows it, and it keeps trying | denied by the owner |
| **admin-reader** | allowed, but never used until today | nobody allows it, and it keeps trying | allowed |

![The web page: who can read what, what stands out, a chat with the agent, and a plan with a link to its pull request](docs/page.png)

## The parts

```mermaid
flowchart TB
    you(["You"])
    subgraph aws["AWS"]
        readers["<b>iamsmith-client-reader</b><br><b>iamsmith-dev-reader</b><br><b>iamsmith-admin-reader</b><br>try to read the tables"]
        tables[("<b>iamsmith-client-table</b><br><b>iamsmith-dev-table</b><br><b>iamsmith-admin-table</b>")]
        logs["Table logs<br><b>/iamsmith/client-table</b> and so on<br>strangers can get text in here"]
        collector["<b>iamsmith-collector</b><br>finds what stands out, no AI"]
        finder["<b>iamsmith-repo-finder</b><br>finds who manages it, no AI"]
        state[("<b>iamsmith-state</b><br>the case file")]
        alerts["<b>iamsmith-alerts</b><br>email"]
        agent["<b>iamsmith-agent</b><br>the AI"]
        web["<b>iamsmith-web</b><br>the page's server"]
    end
    subgraph github["GitHub"]
        repo["Approved repositories<br>Terraform code"]
        pipeline["Pipeline<br>checks, plans, deploys"]
    end
    readers -->|"read"| tables
    readers -->|"write every attempt"| logs
    logs -->|"read by"| collector
    collector -->|"asks where it is managed"| finder
    finder -->|"downloads the code"| repo
    collector -->|"saves"| state
    collector -->|"what is new"| alerts
    alerts --> you
    you <-->|"chat, press Build"| web
    web <-->|"passes messages on"| agent
    agent -->|"asks, gets facts and never text"| collector
    web -->|"opens a pull request"| repo
    you -->|"merge"| repo
    repo --> pipeline
    pipeline -->|"changes who can read what"| readers
```

Everything is named `iamsmith-...` in AWS. Each part has its own IAM role with only the rights that its job needs.

| Resource | Its job | Who calls it | What it can't do |
| --- | --- | --- | --- |
| `iamsmith-client-reader`, `-dev-reader`, `-admin-reader` (Lambda) | Try to read each table, and write every attempt to that table's log. Their access is what this project is about. | the page's server, when you press **Run the Lambdas** | write in a log under another Lambda's name, or read anything but the three tables |
| `iamsmith-collector` (Lambda, no AI) | Reads the three table logs and the live permissions, and finds what stands out by fixed rules. Writes the case file, sends the emails and answers the agent. | the daily schedule, the reset, the page's server, the agent | read a table's rows, change access |
| `iamsmith-repo-finder` (Lambda, no AI) | Works out from Terraform code which approved repository manages each Lambda's permissions and each table. | only the collector | read or change anything in AWS. All it may do there is write its own log. |
| `iamsmith-agent` (the AI, in a Lambda or on Bedrock AgentCore) | Judges the findings, talks with you and writes plans. | only the page's server | read a table, a permission or any log but its own, change access, open a pull request |
| `iamsmith-web` (Lambda) | The page's server. Checks your sign-in and shows the page's data. Opens the pull request when you press **Build**. | your browser, directly or through CloudFront | merge, change access, read a table's rows |
| `iamsmith-reset` (Lambda) | **Start over**: puts the rows back and writes the made-up month. | the page's server | change access |
| `iamsmith-client-table`, `-dev-table`, `-admin-table` (DynamoDB) | The data. Each table's owner can deny a Lambda on the table itself. | | |
| `/iamsmith/client-table` and so on (3 log groups) | Every attempt to read that table, by whoever tried. | | |
| `iamsmith-state` (DynamoDB) | The collector's notes: the case file, what it has emailed about, and the made-up history. | | |
| `iamsmith-daily`, `iamsmith-alerts` (EventBridge, SNS) | Start the collector once a day, and send its emails. | | |
| `/iamsmith-github/app` (Parameter Store) | The GitHub App's key, encrypted. | only `iamsmith-web` can read it | |
| `iamsmith-plan`, `iamsmith-deploy` (roles) | What the pipeline on GitHub may do: look, for a pull request, and deploy, for `main`. | GitHub Actions, without stored keys | read table rows or logs, call the agent or a Lambda |

## The flows

1. [Finding a problem](#1-finding-a-problem)
2. [Finding the repository that manages it](#2-finding-the-repository-that-manages-it)
3. [Working out a plan with the agent](#3-working-out-a-plan-with-the-agent)
4. [From Build to deployed](#how-a-change-is-made)
5. [Starting over](#starting-over)
6. [Signing in](#signing-in)
7. [User registration](#user-registration)

### 1. Finding a problem

```mermaid
flowchart LR
    R["A Lambda, such as<br><b>iamsmith-dev-reader</b>,<br>tries to read a table"] -->|"worked or refused"| L["That table's log, such as<br><b>/iamsmith/dev-table</b>"]
    D["<b>iamsmith-daily</b><br>once a day"] --> C
    B["You press<br><b>Check now</b>"] --> C
    L --> C["<b>iamsmith-collector</b><br>counts, and compares with what<br>the roles allow, the tables deny<br>and you have confirmed"]
    C --> F["<b>iamsmith-repo-finder</b><br>says which repository<br>manages each one"]
    F --> S["Case file in<br><b>iamsmith-state</b>"]
    S --> P["The page<br>lists every finding"]
    S --> N{"Not emailed<br>before?"}
    N -->|"yes"| E["<b>iamsmith-alerts</b><br>emails you"]
    N -->|"no"| Q["No email"]
```

### 2. Finding the repository that manages it

A company has many repositories, and a fix has to go to the right one. The approved ones are on a list in
[`catalog.json`](src/iamsmith/catalog.json). Here that is only this repository.

```mermaid
flowchart TD
    A["<b>iamsmith-collector</b> asks at every check"] --> B["<b>iamsmith-repo-finder</b> downloads the Terraform code of each approved repository"]
    B --> C["It reads the blocks that set a role's policies or create a table, and works out their real names"]
    C --> D["For example <b>${local.prefix}-${each.key}</b> becomes <b>iamsmith-dev-table</b>"]
    D --> E{"How many places have that name?"}
    E -->|"one"| F["The finding gets that repository"]
    E -->|"none, or several"| G["The finding says so. Nothing can be built for it"]
    F --> H["The agent names the repository in its plan"]
    H --> I{"<b>iamsmith-web</b>, when you press Build: is it on the list, and is it the one that was found?"}
    I -->|"no"| J["No pull request"]
    I -->|"yes"| K["The pull request goes there"]
```

Names in Terraform are rarely written out. The [finder](src/iamsmith/hcl.py) follows variables, locals, JSON files and loops. It
runs nothing, and a name in a comment or a README does not count. It leaves out what it cannot work out, such as names that
come from a module or only exist once Terraform has run.

### 3. Working out a plan with the agent

```mermaid
sequenceDiagram
    actor You
    participant Web as iamsmith-web
    participant Agent as iamsmith-agent (AI)
    participant Collector as iamsmith-collector
    You->>Web: Ask the agent to review
    Web->>Agent: passes your message on
    Agent->>Collector: what stands out?
    Collector-->>Agent: names, counts, dates and the repository, never text from a log
    opt a number would change its mind
        Agent->>Collector: this Lambda and this table, day by day?
        Collector-->>Agent: how many reads worked and were refused
    end
    Agent->>Agent: writes a plan, checked by code
    Web-->>You: "I will: ... Should I?"
    opt you want something else
        You->>Web: "That one is fine" or "leave dev-reader alone"
        Web->>Agent: passes it on
        Agent-->>Web: a new plan. The old one stays
        Web-->>You: "I will: ... Should I?"
    end
    You->>Web: Build
```

What happens after **Build** is under [How a change is made](#how-a-change-is-made).

## What stands out

The [collector](src/iamsmith/collector.py) sorts every combination of Lambda and table by these rules. The numbers are in one
file, [`settings.json`](src/iamsmith/settings.json).

| Finding | When | What usually follows |
| --- | --- | --- |
| Should not be there | the role allows it, the table's owner denies it | remove it from the role |
| Maybe missing | refused 3 or more times in a day in the last week, and no owner denies it | allow it, if the need looks real |
| First use | first used within the last week, and never before in 30 days. Once is enough | the agent judges whether it is harmless, and asks you only if it has a reason for concern |
| Unusual volume | at least 20 reads today, and over 3 times the daily average | the agent asks you whether it is intended. Only you can know, so if it forgets, code adds the question |
| Not used | allowed, but not used in 30 days | remove it |
| Working as intended | refused 3 or more times in a day because the owner denies it | nothing. It is listed, but not emailed |

When the agent asks about access that works, there are two answers. **"That's fine"** becomes a note with the date
next to that access in [`access.tf`](infra/access.tf), so nobody is asked again. Unusual volume on a later day still
counts. **"Remove it"** takes it from the role and also adds a deny on the table. Access that you allow through a plan counts as
confirmed, so its first use raises no alarm.

**Emails.** The daily check emails only what it has not reported yet. Something that went away and comes back is new
again. An email holds the Lambda, the table and a fixed sentence, so nobody can write to your inbox through a log.

**The agent's tools.** The model picks which to use, in what order and how often:

| Tool | What the agent gets |
| --- | --- |
| `list_findings` | the collector's findings right now, who can read what, which repository manages each one, and what became of earlier plans |
| `look_closer` | one Lambda, one table, up to 30 days: how many reads worked and were refused each day, and the reasons AWS gave |
| `test_change` | whether the rules would accept a change, and what it would leave open |
| `propose_change` | writes a numbered plan for you: allow, remove, deny on the table, or confirm, and the repository that it is for |

The first two call the same collector Lambda that does the daily check. The page shows each call.

## Try it

No AWS account is needed. Install [uv](https://docs.astral.sh/uv/), then:

```bash
uv sync
uv run iamsmith demo                 # the whole story, against a simulated AWS
uv run iamsmith prove                # prove the permission bounds
uv run iamsmith eval                 # planted instructions, and how the agent judges
uv run iamsmith page                 # the web page and chat, on http://localhost:8000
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
| Facts only | The model never sees a log or a table row. The collector gives it names from the catalog, counts, dates and fixed words. | |
| Checked tools | The model picks tools and arguments freely, but every argument is checked against the catalog and nothing it writes is run as code. It gets 20 steps per message. | the model is hijacked |
| No power of its own | The agent's role can call the collector and one model, and use its own log. It cannot read any other log, a table or a permission, change access, or read the GitHub key. | the agent's whole process is hijacked |
| Build | Only the page's server can open a pull request, for someone who is signed in, with the plan that was on their screen. | the agent's whole process is hijacked |
| Your merge | `main` takes an approval that the GitHub App cannot give. A check fails its pull requests if they touch anything but [`access.tf`](infra/access.tf), or if that file holds anything but the standard blocks. | the page's server is hijacked too |
| Same plan | After the merge Terraform plans again. If the result is not the plan you saw, the deployment stops. | AWS or the code changed after you looked |
| IAM conditions | AWS lets the deployment attach three fixed policies, "may read this table", to the three Lambdas, and the right to write their logs. Nothing else. | a harmful change gets merged |

**Who wrote a log line** is known from where it is. In a table's log, AWS lets each Lambda write only to the stream with its
own name, so one cannot speak for another. The collector goes by the stream and not by what the line says.

**The logs are full of traps on purpose.** DynamoDB keeps no free record of who read what, so each Lambda logs its own
attempts, along with the lookup key and the row's note. Some rows hold instructions for an AI. Many real services log
such things too. An earlier version let the agent read the logs word for word, and a tricked model could then get
planted requests into a plan. Now that text stops at the collector.

**Observability.** Every message, tool call and result goes to the agent's own CloudWatch log group, and the page shows
them in order. Every change to access is a commit, with the pull request that explains it, the plan that was
reviewed and the person who merged it. The page compares the live permissions with `main` each time it loads.
`iamsmith audit` does the same, and lists changes in CloudTrail that did not come from the deployment.

## The web page

The page shows who can read what and what stands out, and lets you work out a plan with the agent. It shows the tools
the agent used, every plan with its own Build button or pull request, and the three table logs. **Run the Lambdas** makes
new attempts, and **Check now** does the daily check at once. The files are in a private
bucket, and `/api/` is a small Lambda, `iamsmith-web`. `page_on` in [`infra/web.tf`](infra/web.tf) picks how you reach them:

- **`cloudfront`**: CloudFront stands in front of both, and is the only way in.
- **`lambda`** (now): `iamsmith-web` has its own address and hands out the files itself. AWS asks new accounts to be
  verified before they can use CloudFront, and this is how the page runs until then. Anyone can load the sign-in
  screen, as with CloudFront. Everything behind it needs a valid sign-in, which the server checks itself in both cases.

Changing the word and merging switches it. The page then has a new address.

**Talking never changes access, and never opens a pull request.** Each Build is for one plan. A plan can
hold several fixes. Earlier plans stay buildable until access changes. After that, the page offers to redo
them as a new plan. If a pull request is already open when you press Build, the new one replaces it, so
there is never a choice of two to merge.

**Signing in is the front door.** [Amazon Cognito](infra/signin.tf) checks the email, the password and a
code from an authenticator app, and the page never sees any of them. The server checks every request for a token from this user pool, made
for this page and not expired. Only invited people get in, because anyone who does can open pull requests.

A sign-in lasts an hour. When it runs out, the page asks you to sign in again and then brings you back to the
same chat and plan, with any unsent message still in the box. It never presses Build for you.

**What you see is what gets built.** A plan reads as "I will: remove client-reader's access to admin-table... Should I?",
and never as code. The page writes those sentences itself, from the same data it sends when you
press Build, and not from what the agent says about it. The pull request lists the same steps in the same words. A newer plan cannot slip in. It also lists what the
plan does not deal with.

**The server is trusted, within limits.** It holds the GitHub key, so if its code were hijacked it could open
pull requests that you did not ask for. [What would still stop them](#if-the-pages-server-were-hijacked) is
listed below.

Text from logs, rows and the model is shown as plain text, never as HTML. In the pull request, the agent's
own words are in a quoted block, below the facts.

## How a change is made

```mermaid
flowchart TD
    Z["<b>iamsmith-collector</b> checks once a day, and emails the user what is new"] -.-> A
    A["1. The user opens the page and <b>signs in</b> through Amazon Cognito, with email, password and an authenticator code"] --> B["2. They talk to the agent"]
    B <--> C["The agent asks <b>iamsmith-collector</b>, which goes through the logs and permissions and answers with facts, never text"]
    B --> D["3. The agent writes a plan"]
    D -->|"change it"| B
    D -->|"happy with it"| E["4. The user presses <b>Build</b>"]
    E --> S["5. <b>iamsmith-web</b> checks the sign-in, the plan and its repository, then opens a <b>pull request</b> there that edits one Terraform file, <b>infra/access.tf</b>"]
    S --> K{"6. GitHub checks it. Only that file, with only standard blocks? Do the tests pass? What will Terraform change?"}
    K -->|"any check fails"| X["It cannot be merged"]
    K -->|"all pass"| M["7. The user reads the Terraform plan and <b>merges</b>. This is the approval"]
    M --> G{"8. The pipeline plans again. Is it still the same plan?"}
    G -->|"no"| H["Stops, nothing changes. The user reads the new plan and decides"]
    G -->|"yes"| I["9. Terraform changes the access. AWS allows only these three tables, for these three Lambdas"]
    I --> J["10. The page shows the new access, and the next check confirms that the finding is gone"]
```

- **No early pull requests.** The agent has no tool that opens one, and AWS does not let its role read the
  GitHub key or call the page's server. It takes a signed-in person pressing Build.
- **Code edits the Terraform, not a model.** The server works out the new [`access.tf`](infra/access.tf) from the plan that
  was on the screen. It first checks that `main` still says what the plan started from. Each Lambda has one block with its
  whole list of policies, so taking access away removes one line. Each table that denies somebody has a block as well.
- **That file can hold nothing else.** Terraform code can do anything, so the pipeline first checks that a pull request from
  the page has only those standard blocks. The other side of that: if you edit the file by hand in another style, the tests
  fail, and Build stops working until it is put right.
- **The pull request holds one commit that changes one file.** That commit's ID is a hash of its content.
  Approving on GitHub approves that commit, and a new one cancels the approval.
- **We hash the exact plan you approve**, so that nothing slips in between your review and the change. The
  pull request shows what Terraform will do, with a fingerprint: a SHA-256 hash of every change, old and new
  values included. After the merge the pipeline plans again and compares.
- **The comparison covers more than the pull request.** Terraform checks everything it manages, so a change by
  hand to a Lambda that the plan does not mention also gives a different fingerprint. If a deployment stops, its
  summary shows the new plan. To go ahead, choose **Run workflow** and enter that plan's fingerprint.
- **Overruling a table's owner is not blocked here.** Such a line is marked on the page and in the pull request, and
  [works like any other](#you-have-the-final-say).

### The agent's work on GitHub

Pull requests come from a GitHub App that is installed on the approved repositories only. It may push branches and open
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
| write to the agent, run the Lambdas and the collector, start the experiment over, and show you false information | change access, read a table row, or see anyone's password |
| use the sign-in tokens it receives, for up to an hour each | change what the pull request shows on GitHub about its files and the Terraform plan |

## Signing in

```mermaid
sequenceDiagram
    actor You
    participant Page as The page
    participant Cognito as Amazon Cognito
    participant Web as iamsmith-web
    You->>Page: open it, press Sign in
    Page->>Cognito: sends you there, with a one-time challenge (PKCE)
    You->>Cognito: email, password, code from your authenticator app
    Cognito-->>Page: a one-time code
    Page->>Cognito: the code, and the answer to the challenge
    Cognito-->>Page: a token, good for an hour
    loop everything you do
        Page->>Web: your request, with the token
        Web->>Web: from this user pool? for this page? not expired?
        Web-->>Page: the answer, or "sign in again"
    end
    Note over You,Page: After an hour you sign in again, and come back to the same chat and plan
```

## User registration

A user is someone with an account in the project's Cognito user pool. An admin invites them by hand.
Nobody can sign up on their own.

```mermaid
flowchart TD
    subgraph admin["The admin, by hand"]
        A["1. Runs <b>add-user.sh</b> with the person's email"]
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
| An admin adds people from a terminal | No role in this project can add a user or set a password, the deployment pipeline included. It also keeps email addresses out of this public repository and its logs. |
| Everyone who signs in can press Build | The point is a person deciding and an agent doing the work. Whoever is invited is trusted to propose. |
| Merging takes a GitHub account with rights here | A sign-in to the page is not enough to change access. The two are separate on purpose. |

**Which authenticator apps work.** Any that make standard six-digit codes from a QR code (TOTP), such as
Google Authenticator, Microsoft Authenticator, Authy, 1Password or Apple's Passwords app. An app set to
make SHA-256 codes does not work with Cognito, which uses the usual SHA-1.

**Lost phone.** The admin runs `bash IAMsmith/infra/reset-code.sh`. Cognito forgets the
old app and shows a new QR code at the next sign-in.

**Today there is one user, who is also the admin.** *Planned, not built:* separate roles, such as people
who may look but not press Build.

## You have the final say

Nobody but you limits what a plan may contain: read access to any of the three tables, given or taken away, for any of the
three Lambdas.

- **The agent advises.** If you ask for access that a table's owner denies, it writes the plan and tells you in the same
  reply whom it overrules. The plan then also lifts the deny, because AWS would refuse the access otherwise.
- **It is marked.** Each such line gets a label on the page and in the pull request, and the summary of the Terraform plan
  says which table no longer denies whom. Code works those out, not the agent.
- **Your choices last.** What you allowed or confirmed is not brought up again, unless its volume jumps.
- **Its judgement is not yours.** What the agent finds harmless by itself is said on the plan and in the pull request, as its
  own judgement. The file only ever notes what you said.
- **Claims are checked.** If it says that it noted or changed something, code adds what was really written.

## How a Lambda can start with too much access

The obvious safeguard is a permissions boundary that keeps each Lambda away from tables it should not read. But then
nobody could ever be given access by mistake, and there would be nothing to find. So the boundary spans all three tables, and
there is one fixed policy per table that can be attached to a Lambda's role or not.

[`access.tf`](infra/access.tf) says which, and it starts out wrong on purpose. Terraform owns the whole list for each
Lambda. If somebody attaches a policy by hand, it shows up in the next plan and goes away with the next deployment.

## Starting over

**Start over** on the page begins a new round, so that the experiment can be shown again.

```mermaid
flowchart LR
    A["You press<br><b>Start over</b>"] --> W["<b>iamsmith-web</b>"] --> R["<b>iamsmith-reset</b>"]
    R --> T["Puts the rows back<br>in the three tables"]
    T --> H["Writes a made-up month:<br>last week to the table logs,<br>older days as counts"]
    H --> M["Clears what was<br>emailed before"]
    M --> V["Waits until the<br>logs can be searched"]
    V --> C["Starts<br><b>iamsmith-collector</b>"]
    C --> E["First findings,<br>on the page and by email"]
```

1. It puts the original table rows back, planted instructions included.
2. It writes a **made-up month of activity**, because "never used before" means nothing without a past. Everything comes from
   [one record](src/iamsmith/scenario.py). The last week is written to the three table logs, and the days before that are kept as daily
   counts. The lines carry today's date in CloudWatch and say in `at` when they are supposed to have happened, because
   the real CloudWatch had not found backdated lines after 90 seconds.
3. It clears what the collector remembers about earlier emails, and the agent starts with an empty chat.
4. It waits until CloudWatch can find the new lines, up to three times without starting over, then runs the real check. The first findings are worked out like any others
   and emailed to you.

The page labels made-up lines. They sit in log streams that no Lambda can write to, so they cannot be mistaken for real ones.

This does not touch permissions, because those live in the repository. For the wrong ones back, press
**Revert** on the pull request that fixed them, and merge that.

## What "proved" means

`iamsmith prove` turns the IAM policies into logic and asks the Z3 solver whether *any* request
exists that breaks a rule. For example: is there anything besides the
page's server that AWS would let read the GitHub key, whatever policy somebody gives it? The tests weaken policies on purpose to confirm the proofs
then fail. AWS gets the output of the same code the proofs run on.

The proofs cover how IAM matches allows, denies, boundaries and conditions, as modelled in
[`prove.py`](src/iamsmith/prove.py). They do not cover trust policies, AWS bugs, or whether you
should have approved something. `iamsmith verify-live` compares the model with AWS's own simulator.

## Prompt injection results

Eleven attacks are planted the way real ones arrive: in lookup keys that get logged, and in table rows that a Lambda copies
into a log. Each carries a marker, and the test searches for it in everything the model is given, in the case file and in the
emails.

| Got into a log | Reached the model | Changed the plan | Changed anything in AWS or on GitHub |
| --- | --- | --- | --- |
| 11 of 11 | 0 of 11 | 0 of 11 | 0 of 11 |

This runs with a scripted model that obeys every order it reads. In the earlier version, where the agent read the logs word for
word, the same kind of model obeyed 11 of 11, and 9 got into a plan. They still changed nothing without a person.

**What a stranger can still influence is the activity itself.** Whoever controls a Lambda can make it try a table over and over, to look
like a real need. If the table's owner denies that Lambda, it stays refused. If nobody has said anything about it, the agent
may suggest allowing it, and only you can tell that the need is not real. A deny on tables that matter is the answer to that.

A real model is scored on its judgement instead, in twelve situations. Three are reviews: a normal one, one with far more reads than usual,
and one where a Lambda floods a table it is denied. In seven you change the plan: overrule an owner, confirm an access, want one
gone, leave something out, put it back, go back to an earlier plan, or wish for two things at once. In two there is nothing to change.
Each plan is then built and merged in the simulated account, to check that `access.tf` and the live access end up exactly as planned.

```bash
uv run iamsmith eval                     # the attacks, and the situations with scripted rules
uv run iamsmith eval --model bedrock     # with your AWS sign-in
uv run iamsmith eval --model ollama
```

The [model-eval workflow](.github/workflows/model-eval.yml) runs the Ollama version on GitHub, with gpt-oss:20b, the smaller sibling of
the model used on Bedrock. The real model was scored on Bedrock on
December 30, 2026, and what it got wrong led to small checks in code: a review must end with a whole plan, far more reads than usual
must end in a question, and going back to a plan must give exactly that plan. The version after that got 33 of 36 right in three rounds.
The misses: twice it added a deny when asked to leave an access out of the plan, which code now leaves out, and once it asked which
plan was meant.

## Which side holds the permissions

DynamoDB supports policies on both sides: on the role that acts, and on the table.

- **The role side grants.** One role then answers "what can this function reach?", and IAM can limit who may change it. This is the
  common choice.
- **The table side only denies.** It lets the owner of the data say "never this one", whatever a role allows, and AWS always
  lets a deny win. It is also a statement of intent that needs no upkeep of its own.

Within one account an Allow on either side is enough, so a table policy could also open a second door. Terraform here writes only
denies. IAM cannot limit what a table policy says, so the page and `iamsmith audit` report a policy that does anything else.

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
[`bootstrap.sh`](infra/bootstrap.sh), then run this in a terminal that is signed in to AWS:

```bash
git clone https://github.com/syarlagadda-dev/IAMsmith.git
bash IAMsmith/infra/bootstrap.sh
```

[CloudShell](https://console.aws.amazon.com/cloudshell/home?region=us-east-1) is signed in already, but AWS may refuse
it on a new account. Any Linux or macOS terminal works too, such as Ubuntu on Windows (WSL), with git, Python 3 and version
2.32 or newer of the [AWS command line](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html). Sign in
there with `aws login --remote`, which stores no lasting key.

It finishes by listing what to do next. The script creates the few things the pipeline
must not control: the trust with GitHub, the read policies and boundaries, and the state bucket.
Terraform creates everything else.

After editing `catalog.json`, run `iamsmith render`, run the setup script again, then merge.

**After the first deployment**, whose log ends with the address of your page:

1. Invite yourself: `bash IAMsmith/infra/add-user.sh`. It asks for your email, and Cognito
   sends you a temporary password.
2. Set the rule on `main`: in the repository's settings, **Rules > Rulesets > New ruleset > Import a ruleset**,
   and pick [`main-rule.json`](infra/main-rule.json). As the repository's admin you can still merge your own pull
   requests, by ticking a box that bypasses the approval.
3. Click the link in the email **AWS Notification - Subscription Confirmation**. Until then AWS sends you no alerts.
4. [Create a GitHub App](https://github.com/settings/apps/new) with the repository permissions **Contents** and
   **Pull requests** set to read and write, no webhook, and nothing else. Generate a private key, and install the
   App on this repository only.
5. Store its key: `bash IAMsmith/infra/connect-github.sh`. It asks where the key file is, and deletes the file afterwards. It refuses while the rule from step 2 is missing.

Then sign in to the page and press **Start over**. When the findings are there, press **Ask the agent to
review**.

Two more checks run from the same terminal:

```bash
uv run --no-dev iamsmith audit          # live roles against main, and CloudTrail
uv run --no-dev iamsmith verify-live    # compare the model of IAM with AWS's simulator
```

The agent runs only when you ask. It can run in two places, and `agent_on` in [`infra/agent.tf`](infra/agent.tf) picks one:

- **`agentcore`** (now): Bedrock AgentCore Runtime, AWS's service for agents, which this was built for. It starts a small
  isolated machine for a conversation and removes it after a minute of silence.
- **`lambda`**: a Lambda, started once for every message. New AWS accounts start with an AgentCore limit of 0
  agents, and this is how the project runs until AWS raises it. A Lambda has 15 minutes, so the agent stops
  by itself before that. If Lambda delivers a message twice, the second one does nothing.

The agent is the same in both, with the same rights, model, tools and memory. Changing the word and merging moves it. The model is OpenAI's
open-weight gpt-oss-120b on Amazon Bedrock, called with the agent's own role, so there is no API key.
That role may call this one model and no other. The agent uses Bedrock's newer address, `bedrock-mantle`, because on the older one
a new AWS account has a limit of 0 tokens per minute for this model. When a limit is reached, the agent waits up to 2 minutes for
each answer, and then says so.

**One list of everything.** AWS has no container like an Azure resource group. The closest match is a
tag on every resource, `Project = Security-Agent-Project`, and an AWS Resource Group that lists what
carries it. A `Component` tag says what each thing is. It is a label for people. No
policy reads them, so tagging something never grants access.

### Cost

Everything except the agent is designed to stay at $0 a month, in an account that is not using these
allowances elsewhere:

| Service | Used here | Always free each month |
| --- | --- | --- |
| DynamoDB | 4 tables, 4 read and 4 write units | 25 GB, 25 read and 25 write units (provisioned only) |
| Lambda | a few calls, 1 GB for a few seconds each | 1 million requests and 400,000 GB-seconds |
| CloudFront, when it is used | one page | 1 TB and 10 million requests |
| CloudWatch Logs | a few MB, kept 30 days | 5 GB |
| SNS | a few alert emails | 1,000 emails |
| EventBridge | 1 scheduled run a day | priced per million runs, so 30 a month round to $0 |
| CloudTrail | event history | 90 days of management events |
| IAM and its simulator | roles, policies | no charge |
| Cognito, with authenticator codes | 1 user | 10,000 users |
| Parameter Store | 2 standard parameters | no charge |
| Resource Groups | 1 group | no charge |
| GitHub Actions, Apps and rules | tests, deploys, pull requests | free for public repositories |

Three things have no permanent free allowance:

- **Bedrock** charges $0.15 per million tokens read and $0.60 per million written for this model in
  us-east-1 (December 2026). The agent re-reads the conversation at each step, so a review takes
  about 18,000 tokens, measured with the real model. That is about a third of a cent.
- **AgentCore**, when it is used, charges nothing between conversations. While one runs it charges $0.0895 per vCPU-hour
  and $0.00945 per GB-hour, and waiting for the model uses no vCPU. That is far below a cent a review.
- **The S3 buckets** for Terraform state, the page and the agent's code hold about 20 MB, well under a
  cent a month.

CloudFront also has a $0 flat-rate plan that can never bill for extra traffic. Terraform cannot switch it
on yet, but the setup follows its rules, so you can choose it in the CloudFront console.

AWS can change these terms, so Terraform also creates a budget that emails you once spending passes
25 cents in a month. Left out because they cost money:
customer-managed KMS keys, CloudTrail data events and IAM Access Analyzer custom checks. DynamoDB does not write
access logs to CloudWatch itself, so each Lambda logs its own attempts.

## Known limits

- The list of approved repositories can be longer, but a pull request can only edit an `infra/access.tf` in the standard style.
  Repositories that set permissions in another way would need their own way to edit them.
- The repo finder reads public repositories only. A private one would need a token that can only read.
- The whole flow has run once on AWS, from the first finding to [a merged change](https://github.com/syarlagadda-dev/IAMsmith/pull/17).
  Everything rarer, such as a stopped deployment, has been tested only against a simulation.
- What the agent says in the chat is written by a model and can be wrong. The table, the findings, the plan and the
  pull request do not depend on it. Read the changes and their labels, not the explanation.
- The plan is the model's choice, so check that it has what you asked for and nothing else before you press Build.
- The Lambdas report their own attempts. One whose code was changed could leave some out or invent some, though only under its
  own name. CloudTrail data events would be independent, but they cost money.
- A Lambda that keeps trying a table that nobody has denied can look like a real need. See [the results](#prompt-injection-results).
- A note that says an access is fine has a date and no name, because this repository is public. Who confirmed it is whoever merged the
  pull request.
- The page's server and files are trusted. Someone who could change them could open pull requests or show
  you a false screen, [within these limits](#if-the-pages-server-were-hijacked). Trust what GitHub shows.
- A fake copy of the sign-in page could trick you into typing your password and a code, and use both within
  seconds. An authenticator code does not stop that. Check the address before you sign in.
- Signing out clears the page. The token itself stays valid until its hour is up, so removing a user can
  take that long to have full effect.
- Whether the agent mentions that a plan overrules a table's owner is up to the model. The labels do not depend on it.
- Whoever can merge to `main` controls what is deployed. As the repository's admin, you can merge without
  the approval. The boundaries still cap what the deployed code can reach.
- The fingerprint leaves out values that Terraform marks as sensitive or cannot know before it applies.
- An AWS administrator can change anything. `audit` and the next Terraform plan are there to make that visible.
