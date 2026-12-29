# IAMsmith

The official name of this project is **IAMsmith** (capital IAM, lowercase smith). Use it wherever people see a
name. In code and AWS names it is `iamsmith`.

It finds AWS access that looks wrong, works out a fix with the user in a chat, and opens it as a pull request.
[README.md](README.md) explains the design.

## Commands

```bash
uv sync
uv run ruff check . && uv run ruff format --check .
uv run pytest                  # needs Google Chrome, or CHROME=/path/to/chromium
uv run iamsmith prove          # after any change to policies.py
uv run iamsmith render         # writes the policy files under infra/. A test fails if they are stale
uv run iamsmith eval           # planted text and judgement, with a scripted model
uv run iamsmith demo           # the whole story on a simulated AWS
```

## Rules

- The agent gets facts, never text from a log or a table row. New facts go through `collector.py`, as names from
  the catalog, counts, dates or fixed words.
- The agent never gets the right to change access, read logs or tables, or open a pull request. Merging is the
  approval, and only a person merges.
- `infra/access.tf` is the one place that says who can read what. Code writes it (`access.py`), never the AI, and it holds
  only the standard blocks. Approved repositories are in `catalog.json`, thresholds in `settings.json`.
- Terraform creates everything, and only a deployment from `main` applies it. Nothing here stores AWS credentials.
- This repository is public. Keep email addresses, account numbers and keys out of code, pull requests and logs.
- Keep it free to run, realistic and small. The diagrams in the README must match the code.
