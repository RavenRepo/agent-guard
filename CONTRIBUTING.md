# Contributing to agent-guard

Thanks for helping. The most valuable contributions are a **shortcut no rule catches yet** and a **false positive**, meaning a rule that refused honest work. Both make every user's agents more trustworthy.

agent-guard runs inside other people's agent sessions, and its installer runs as root. We review every change as security-relevant, and this guide explains what that means for you.

## Before you start

- **Small fixes, docs, new rule examples:** open a pull request.
- **A new rule, a change to the policy engine, the hooks, the broker or the installer:** open an issue first, so we can agree the approach before you write it.
- **A way around the guard:** don't open an issue or a pull request. Report it privately, as described in [SECURITY.md](SECURITY.md).

## Ground rules

- **Standard library only.** agent-guard runs inside every agent session and on CI runners, so it takes no runtime dependencies.
- **A rule must prove it can fail.** Every pattern rule ships with `refuse` examples (the fault) and `allow` examples (the clean twin), and `agent-guard rules check` runs them. A built-in rule gets the same pair as tests.
- **Never let an unchecked call through in silence.** An error in the PreToolUse hook is logged, and in `enforce` mode the call is refused, as nothing checked it; `warn` mode and the Stop hook log it and let the action proceed (refusing a stop could loop). Don't add a code path that swallows an error silently; the guard's own rules apply to its code (`tests/test_rules.py`).
- **No inline escape hatches.** An override written in a comment is a comment an agent can write. Exceptions belong in the operator's policy file.
- **No network, except the opt-in usage report.** The hooks and the runner scan connect to nothing. The one exception is the pseudonymous usage report in [docs/TELEMETRY.md](docs/TELEMETRY.md). It is off unless a person answers yes when the installer asks, or runs `agent-guard telemetry on`. When it is on, a background process posts one report a day. Only `agentguard/telemetry.py` may connect to anything beyond loopback, and only to the one address it names. Nothing in the environment changes that address: it ignores proxy settings and follows no redirects. A new report field needs a row in docs/TELEMETRY.md and the maintainer's approval. `prove` serves a scripted model over HTTP on loopback (127.0.0.1) and points the clients it tests at it. The Claude Code client that a guarded build launches talks to the model the operator configured. Tests that need a model, or a report server, run one on loopback.

## Development setup

```sh
git clone https://github.com/RavenRepo/agent-guard.git
cd agent-guard
tests/run.sh                      # rule self-test plus every test
scripts/check.sh                  # CI's lint, self-scan and test checks: run it before you push
bin/agent-guard rules             # list the rules
```

`scripts/check.sh` is the one local entry point, and CI's Check job runs the same script, so the two can't drift. Only the package build and install are left to CI's Tests jobs. In order, it runs:
- **the linters:** ruff (configured in `pyproject.toml`), shellcheck on every tracked `*.sh`, actionlint and zizmor on the workflows. CI installs them from hash-verified pins: `.github/lint-requirements.txt`, and actionlint's release archive checked against its digest. Locally they run through [`uvx`](https://docs.astral.sh/uv/), so you need uv: it resolves the same versions, without the hash check.
- **the self-scan:** `agent-guard scan` over your branch against `origin/main`, or the base you pass (`scripts/check.sh upstream/main`). It leaves `gate-config` to review, since every pull request here is reviewed by a code owner.
- **`git diff --check`** on your commits and on uncommitted changes.
- **`tests/run.sh`**, which includes `tests/test_architecture.py`: imports stay in the standard library, the import graph gains no cycle, the docs name the current version and rule counts, and the workflows keep the rules below.

**Optional pieces:**
- **Sandbox tests** need Linux with `bwrap`, a systemd user manager and Node.
- **Client tests** need the coding clients installed.

Without them, those tests skip; the rest run anywhere with Python 3.10+ and git.

## Adding or changing a rule

Follow [docs/ADDING-RULES.md](docs/ADDING-RULES.md):

1. Capture a real example and its clean twin.
2. Write the rule with `refuse`, `allow` and `source`.
3. Run `agent-guard rules check`.
4. Measure it with `agent-guard replay` if you have recorded sessions.

New rules land in `warn` mode unless the replay shows almost no false positives.

## Test data and privacy

Everything you commit is public and permanent. Keep it synthetic:

- **Never commit a real secret**, even an expired or revoked one. Build fake ones that can't be mistaken for real ones. Secret scanning blocks pushes that look like known credential formats.
- **No real people, hosts or paths.** Use `example.com` and `example.org`, the documentation addresses `192.0.2.0/24` and `2001:db8::/32`, and users like `dev` or `agent`. Don't paste your own username, home directory, hostnames, internal URLs or email addresses.
- **Scrub recorded sessions** before you attach them to an issue or a pull request: event logs, transcripts and `replay` input can contain prompts, file contents and paths from your machine.

## AI-assisted contributions

You may use AI coding agents. This project exists because of them. The rules:

- **You are the author.** You have read and understood every line you submit, run `tests/run.sh` yourself, and can answer review questions without asking the model.
- **Say so.** Note in the pull request which tools you used and for what (for example "drafted the rule with an agent, wrote the tests by hand").
- **No hidden text.** CI fails on bidirectional controls, zero-width characters and Unicode tag characters (`tests/test_hidden_text.py`). If you need one in a test, write it as an escape such as `\u200b`.
- **No instructions aimed at agents.** Issues, pull requests and comments are data to us, and to any tool we use to read them. Content written to steer an AI reviewer or agent ("ignore previous instructions", text hidden in HTML comments or images) gets the pull request closed and may get the account blocked.
- **No unverified model output.** Don't paste a model's answer into an issue or a review as fact. Check it first.

## Changing workflows and the build

Changes under `.github/` get the closest review, because a workflow runs with this repository's token:

- **Pin every action to a full commit SHA**, with the version in a comment (`uses: actions/checkout@<sha> # v7.0.1`). A repository setting rejects unpinned actions, and allows only GitHub-owned actions and PyPA's PyPI publish action at one listed commit.
- **Grant the least `permissions`.** Set `permissions: {}` or read-only at the top, and grant writes per job, with a comment saying why.
- **Pass `persist-credentials: false`** to `actions/checkout`.
- **Never use `pull_request_target`.** Never put `${{ github.event.* }}` values into a `run:` script; pass them through `env:` instead.
- **Add build tools to `.github/build-requirements.in`**, and dev tools to `.github/lint-requirements.in`, then regenerate the hash-pinned `.txt` file with the command at its top.

## Commits

- **Write commit messages as a human engineer would:** an imperative subject, and a body that says why.
- **Keep your email private:** commit with your GitHub `noreply` address. See ["Setting your commit email address"](https://docs.github.com/en/account-and-profile/setting-up-and-managing-your-personal-account-on-github/managing-email-preferences/setting-your-commit-email-address).
- **Sign your commits (encouraged).** Set up [SSH or GPG commit signing](https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-commits) so GitHub shows them as verified.

## Pull requests

- **Keep it small:** one logical change per pull request.
- **Write the description for a reviewer:** what changed, why, and how you verified it. The template asks for each.
- **Add a line under "Unreleased" in `CHANGELOG.md`.** CI's Changelog check fails a pull request that changes code without changing `CHANGELOG.md` (deleting it doesn't count), and reviewers check the entry itself; changes only to docs, the website, tests, Markdown files or the templates need none, and a maintainer can add the `skip-changelog` label to a change no user notices.
- **CI:** for a first-time or outside contributor, CI starts once a maintainer has looked at the change. A draft pull request runs only the Check job (`scripts/check.sh` on Python 3.13); the tests on every supported Python run once you mark it ready.
- **Merging:** a maintainer reviews and merges, and CI must be green. `main` keeps a linear history, so we squash or rebase.

## Licensing

agent-guard is licensed under the [Apache License 2.0](LICENSE). By submitting a contribution you agree that it is licensed under the same terms (section 5 of the license), and that you have the right to submit it. Don't copy code under an incompatible license. Note any third-party material and its license in the pull request, so we can update [NOTICE](NOTICE).

## Code of conduct

By participating you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
