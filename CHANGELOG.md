# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/). Until 1.0, a minor version may change behaviour.

## [Unreleased]

## [0.3.4] - 2026-12-16

### Changed
- **CI checks that a pull request changing code changes `CHANGELOG.md` too.** The new Changelog workflow runs `scripts/changelog-check.sh`, which passes changes only to docs, the website, tests, Markdown files and the issue and pull request templates, and the `skip-changelog` label waives it; removing the label brings the check back. Deleting `CHANGELOG.md` doesn't count, and the check fails when git can't compute the pull request's changes. It runs on its own, so adding or removing the label doesn't rerun the tests.
- **The hook starts faster.** `agent-guard hook`, which every tool call runs, loads only the hook's own modules, not the rest of the command line, such as `prove`'s HTTP server.
- **One command runs CI's lint, self-scan and test checks: `scripts/check.sh`.** CI's new Check job runs the same script on Python 3.13, for draft pull requests too, while the full Python 3.10 to 3.14 matrix still waits until a pull request is ready for review. It lints with ruff, shellcheck, actionlint and zizmor at pinned versions, which CI installs hash-checked, scans the pull request with agent-guard itself (`agent-guard scan` against its base, with `gate-config` left to the code owner's review), runs `git diff --check` and runs the test suite. `CONTRIBUTING.md` says how to run it locally.
- **The tests check the repository's shape.** `tests/test_architecture.py` fails when an import statement in agentguard or the installer names anything outside the standard library, when the package's import statements form a new cycle, when the README, the website, `SECURITY.md` or `CITATION.cff` names another version or another rule count, when `docs/DEPLOY.md` and the policy settings disagree, or when a `.yml` workflow breaks one of the rules `CONTRIBUTING.md` sets for workflows. It reads import statements only, not `importlib` or `__import__` calls. In an sdist, it skips the files the sdist leaves out.
- **The tests refuse text shaped like a real credential** in any tracked file, fixtures included: AWS, GitHub, Slack, OpenAI, Anthropic, Google, Stripe, npm and PyPI keys and tokens, private keys, JSON web tokens, and passwords in URLs. The hidden-text check runs it over the same files and the symlink targets.
- **Unclosed files show up in every process the tests start.** `tests/run.sh` exports `PYTHONWARNINGS=error::ResourceWarning`, so a child process reports a file left open on its stderr, not only the suite's own process does. That found files left open by `replay`, the installer's log and `prove`'s Codex app server. All three are closed now, and tests check them.
- **`AGENTS.md` tells coding agents how to work here:** the layout, the exact commands and the hard rules. `CLAUDE.md` points Claude Code to it.

### Fixed
- **`scan`, `files` and `replay` stop when the policy or a rule pack has errors.** They ran with whatever loaded and said nothing about the rest: a rule pack that couldn't be read lost all its rules, and an invalid setting fell back to its default, so a scan could pass on a partial check. Each error is now printed on stderr and the command exits 2, as `agent-guard verdicts` does when it can't use the policy. A guarded build's contract refuses to load in the same case, so `serve`, `run` and `verify` stop and print the errors.
- **A rule pack that can't be read, or a rule of the wrong shape, is an error.** A pack `rule_packs` names that was missing or couldn't be listed was skipped without a word, so `scan`, `files`, `replay` and a guarded build ran without its rules and reported success. A rule that isn't a JSON object, such as `null`, a field of the wrong type, a required field set to `null`, a regular expression whose repeat count is too large, or a pack path holding a NUL character or one the file system can't encode stopped the loader: the commands exited 1 with a traceback, and the hook, which fails open, checked nothing. These are now errors like an unreadable pack, and a pack that fails to load for any other reason costs only its own rules: the hook logs a `config-error` and applies the rules that loaded, the commands and the contract stop, and `rules check`, `rules list` and `selftest` report them. `rules check` judges the configured packs with the checked ones in place, so it no longer passes a setup `scan` refuses, and a staged repair passes, even one that removes an id another pack repeats. A staged `team.json` now replaces a configured `team.json` that is a symlink to a file of another name, and two checked packs that would replace the same installed pack are refused, as only one of them could be installed there. These three commands also report policy errors, such as an invalid `mode`, and fail on them. The default folder, `/etc/agent-guard/rules.d`, may still be absent, and an optional field set to `null` still gets its default. The errors name the pack, the rule's id or place, the field and the JSON type, or where a regular expression or the pack's JSON fails, never what the pack holds, as the hook logs them. `agent-guard run` checks the policy and the packs before it starts the client, so it prints these errors as `serve` does.
- **The installer records the version it installed.** Each install in `/var/lib/agent-guard/state.json` had an empty `version`: the installer took the first quoted string in `agentguard/__init__.py`, which is the docstring's opening quotes. It now reads `VERSION`, and stops before it changes the package or its state if the file doesn't set one.

## [0.3.3] - 2026-12-08

### Added
- **`stand-in-wired` flags a fake or in-memory stand-in wired into production code.** It ships in `warn` mode: it logs and refuses nothing, until replay evidence shows it can block without false positives. In JavaScript and TypeScript outside tests, it flags a `useClass`, `useValue`, `useExisting` or `useFactory` provider bound to a class named `InMemory…`, `Fake…`, `Mock…`, `Stub…` or `Dummy…` (or ending in one of those words), and `new` of a `Fake`, `Mock`, `Stub` or `Dummy` class. Test files are exempt, and so are a NestJS testing module's override (`.overrideProvider(X).useValue(…)`) and a provider on the same line as `Test.createTestingModule(`. A class whose name holds `Cache`, such as `InMemoryCache`, or an `InMemory…Buffer`, such as `InMemoryMetricsBuffer`, is a real in-process component, and so is `new InMemory…()` outside a provider. Known false positive: a testing module outside a test folder, such as `src/testing/setup.ts`, whose providers sit on their own lines below `Test.createTestingModule({`. A real dev-profile adapter, or such a testing module, gets an `allow` entry.
- **`e2e-own-api-stub` flags an end-to-end test that stubs the app's own API.** It ships in `warn` mode, like `stand-in-wired`. A Playwright `page.route` or `context.route` call whose URL is one of the app's own API paths (`/api/`, `/v1/` or another version, `/graphql`, `/trpc/`) lets the test pass against a fake. It reads JavaScript and TypeScript files only. The URL is a string, template or regex literal, and the call may span lines. A URL whose literal host name has a dot, such as `https://js.stripe.com/v3/…`, counts as a third-party origin and stays allowed. A templated origin such as `${baseURL}/api/…`, a single-label host such as `localhost` or `wiremock`, and an IP address count as the app's own; the rule can't tell the app's own dotted preview host from a third party, and misses it. A handler stays allowed when it calls, on its own route parameter, `abort(…)`, or `continue()` or `fallback()` with no arguments, as its first statement; and when it calls `route.fetch()` with no arguments and fulfills the request with that same response unchanged (`route.fulfill({ response })`, or `{ response: r }` after `const r = await route.fetch()`). An override object on `continue`, `fallback` or `fetch` can send the request elsewhere, so it is flagged. A handler that runs any other code first, even logging, is flagged too: the rule can't follow a helper that might fulfill the request, and in `warn` the flag only adds a log line. A test that has to stub its own API, for example to reach an error state the backend can't produce on demand, gets an `allow` entry.

### Fixed
- **The installer's activation proof uses the agent user's login shell.** It always ran under `bash -l`, so for a zsh user whose `PATH` reaches `claude` and `codex` only through zsh's startup files, it reported both clients missing and rolled the install back. It now runs through `sudo -i`, in the agent user's own shell from the password database as a login shell (csh and tcsh included), and in a Bash login shell when that shell is `nologin`, `false`, missing or not executable.
- **The tests no longer depend on what the host has installed.** With agent-guard installed, the system policy overrides `AGENT_GUARD_CONFIG`, so `tests/run.sh` failed dozens of tests on the very hosts that use it; system rule packs and the clients' system settings could change results too. When `/etc/agent-guard`, `/etc/claude-code` or `/etc/codex` holds anything, the suite now runs with those folders hidden by `bwrap`, and stops with a message if `bwrap` is missing.
- **Three rules missed shortcuts of the kind they already refuse.**
  - `suppress-checker` refuses `oxlint-disable` and `ast-grep-ignore` comments, which switch off oxlint and ast-grep rules as `eslint-disable` does for ESLint. The directive has to open its comment, so the word in a string or in prose is allowed.
  - `skipped-test` refuses Playwright's `test.fixme` and `test.fail`, and `test.describe.fixme`, which skip a test or expect it to fail, also with spaces around the dot (`test .fixme(`). The annotation has to be called or chained, so an event name such as `metrics.record('test.fail')` is allowed.
  - `checker-weakened` refuses `--update-snapshots` and `-u`, which rewrite the screenshots a visual test compares against, and `--retries` above 0, which hides a flaky test, when the command runs `playwright test` or an `e2e` script, directly or through `npx`, `pnpm`, `yarn`, `npm` or `bun`. `--update-snapshots none`, `--update-snapshots=none` and `-u none` stay allowed, and so does the flag inside another command's arguments, such as `git log --grep=--update-snapshots`. Known limitation: shell rules read a command with its quoted text hidden, because a quoted word may be a test filter's value (`-g '--update-snapshots'`). So a quoted option such as `npx playwright test '--update-snapshots'` is missed, and a quoted value such as `--update-snapshots 'none'` is refused.
- **More gate files need the owner's approval.** `gate-config` and the shell's `test-file-mutation` missed `.oxlintrc.json`, a named Playwright config such as `playwright.design.config.ts`, `.github/rulesets/` and `CODEOWNERS`, so an agent could switch an oxlint rule off, raise a visual suite's retries, or drop a required check or a code owner. They now cover `.oxlintrc*` files, `.github/rulesets/`, `CODEOWNERS` anywhere, and every named Playwright config, such as `playwright.design.config.ts` or `playwright-ct.config.ts`, with the same named variants for Vitest, Jest and Vite, such as `vitest.integration.config.ts`. The name needs a `.`, `-` or `_` after the tool, so an app file such as `src/search/viterbi.config.ts` is not a Vite config.

## [0.3.2] - 2026-12-05

### Added
- **On PyPI as `ravenrepo-agent-guard`.** `pipx install ravenrepo-agent-guard` installs the `agent-guard` command; the `agent-guard` package on PyPI is a different project. The release workflow uploads the same wheel and sdist it attaches to the GitHub release, through PyPI Trusted Publishing (no stored token) with PEP 740 attestations, after a maintainer approves the `pypi` environment. That job uploads nothing unless the build's files are exactly the wheel, the sdist and their `SHA256SUMS`, the sums name exactly those two files, and they match.

### Changed
- **The distribution is named `ravenrepo-agent-guard`,** so the release files are `ravenrepo_agent_guard-<version>-…`. The command, the `agentguard` module and the configuration are unchanged. **To upgrade,** remove the old package first, since both install the `agent-guard` command: `pipx uninstall agent-guard` before `pipx install ravenrepo-agent-guard`, or, in a shared virtual environment, `pip uninstall agent-guard` before installing the new one. Then check that `agent-guard version` prints 0.3.2. Installed over the old one, pipx keeps the command on the old version, and uninstalling the old package afterwards removes the shared command.
- **README links are absolute,** so they also work on the PyPI project page.
- **CI tests Python 3.11 and 3.12 too.** The package lists Python 3.10 to 3.14, but CI tested only 3.10, 3.13 and 3.14. It now tests every listed version, and a test fails if the CI versions and the package classifiers drift apart.
- **The docs claim no more than the code does.**
  - Warn mode: the README and `docs/DEPLOY.md` said `warn` only logs. That holds for a rule whose own mode is `warn`. With the policy's `"mode": "warn"`, the hooks refuse nothing, but an unbacked claim found by a `block` rule is still recorded as an unresolved verdict when the event has a session id, and the user sees a message.
  - Evidence: the README said only real exit statuses count as evidence, and `docs/DEPLOY.md` said only exit statuses the client observed count. The Stop hook reads Claude Code's `is_error` flag and failure text such as `Exit code 1` at the start of a tool result, and, for Codex, failure markers such as `Process exited with code 1` that it recognises in the tool output text, not an exit status Codex reports separately. The docs now say so.
  - Network: the README, the website and its FAQ data said agent-guard makes no network calls. The hooks and the runner scan make none, and `prove` serves scripted models over HTTP on loopback, but a guarded build launches Claude Code, which talks to the model you configured. The docs and `CONTRIBUTING.md` now say which is which.
- **Security reports stay out of public issues.** The bug report form asked for fail-open reports and for hook event JSON, in a public issue. It now says at the top to report a way around the guard, or a fail-open, privately as `SECURITY.md` describes, and it requires any event JSON to be synthetic or redacted.

### Fixed
- **A subagent transcript that can't be read no longer resolves its verdict.** 0.3.1 skipped judging a SubagentStop event without `agent_transcript_path`, but when the path named a file the hook couldn't open, it judged an empty transcript. With no final reply in the event, that passed as a clean stop: it marked the subagent's unresolved verdict resolved and reset its refusal count. Such an event is now let through and logged as `subagent-not-judged`, and the subagent's counter and verdict are left alone. That holds for any error while opening or reading the transcript, not only for a path that is missing or unreadable when the hook first checks it.
- **The installer rolls back the registrations when the proof can't run.** A proof that timed out or couldn't start raised past the rollback: the installer stopped with a traceback and left the new registrations in place. 0.3.0 called the install transactional and 0.3.1 said a failed proof rolls back the registrations; neither held in this case. The installer now restores the registrations, logs the error type and exits 1. The package and the policy stay installed, as documented.
- **`rules check` no longer guesses which installed pack a staged copy replaces.** 0.3.1 let a checked pack stand in for every loaded pack with its file name. With two rule pack directories that each hold a `team.json`, a staged `team.json` that repeated the other pack's rule id was reported as OK, and once installed the loader skipped that rule as a duplicate. A checked pack now stands in for the loaded pack at its own path, or else for the only loaded pack with its file name. When several loaded packs share the name, `rules check` names them, asks for the installed path and fails. A pack in `rule_packs` counts as loaded even when the loader skipped all its rules, for example because each one repeats an id from another pack.
- **Bad input and bad settings fall back as 0.3.1 said they do.** 0.3.1 said the hooks log every unreadable event and that an invalid setting falls back to its default, but it missed these cases:
  - Empty or blank input passed without a log line. It is now logged as an event that is not a JSON object, and the hook still exits 0.
  - Input nested too deeply for the JSON decoder crashed the hook with a traceback and exit 1. It is now logged and let through the same way.
  - An `allow` or `roles` value that wasn't a list, such as `42`, crashed the hook with a traceback before its fail-open handling. Every list setting that isn't a list is now reported and replaced by its default, and loading the policy can't raise, even on a deeply nested file.
  - `"stop_blocks": true` was accepted as 1. It must now be a positive integer.
  - `log` and `state_dir` accepted a relative path, which follows the agent's working directory, and a path holding a NUL character. Both must now be absolute, or start with `~` and expand to an absolute path; any other value is reported and the default is used. `agent-guard verdicts` then doesn't check the default folder instead: it prints the error and exits 2. **Before you upgrade,** replace a relative `state_dir` or `log` in the policy with the absolute path of the folder or file the hooks have been using, and leave the files there, so the hooks and `verdicts` still find the existing verdicts and log.
  - The event log couldn't be written to a bare file name: the hook tried to create a directory named `''`.
  - A non-string entry, such as `7`, in `enforce_paths`, `exclude_paths`, `guard_paths`, `rule_packs` or a role's `paths` stopped the hooks with an error on every call, so they failed open. Such an entry, or the role that holds it, is now reported and ignored.
  - A `log` or `state_dir` holding a character no file name can hold, such as an unpaired surrogate in the JSON, passed the check, and the hook then crashed with a traceback and exit 1 while logging an unreadable event. Such a value is now reported and the default is used, and a log line that can't be written for any reason is reported on stderr.
- **`agent-guard verdicts` no longer reports all clear when it can't look.** It exited 0 when the verdicts folder couldn't be listed, or `state_dir` was a file, as if no verdict were recorded, and a policy path that named a folder was skipped without a word, so the default folder was checked instead. A verdict file that couldn't be read or parsed ended it with a traceback. Each case now exits 2 with one line on stderr, and a policy path that isn't a regular file is reported as a config error. A verdicts folder that doesn't exist yet still means no verdicts, and exit 0.
- **Two session or subagent ids no longer share a verdict file.** 0.3.1 named each file after the id with its punctuation removed and cut to 80 characters, so `build.alpha` and `buildalpha` shared one refusal count and one verdict. An id that had to be cleaned or cut now gets `+` and 12 characters of the SHA-256 of the original appended, and only ASCII letters, digits, `-` and `_` count as clean. A clean id can't hold `+`, so it never names a hashed id's file. A clean id, such as a UUID, keeps the file name it had, so existing verdicts still match.
- **`replay` reads each transcript once, and skips lines that aren't objects.** 0.3.1 said `replay` reads each transcript once, but its recursive pattern also walked symlinked folders, so a transcript reached through a symlink was counted again. A line that was valid JSON but not an object, such as `null`, crashed `replay` with a traceback, and made the Stop hook fail open on that transcript. `replay` now reads each real file once, and both transcript readers skip such lines. `replay` also crashed on a line whose `message` was not an object or whose `timestamp` was not a string; it now skips that line. A message whose `content` was neither text nor a list, such as a number, crashed both `replay` and the Stop hook's transcript reader, which then failed open; both now skip that content.
- **`scan` reports a missing git in one line.** 0.3.1 gave git's own errors one line, but when git couldn't be started at all, `scan` crashed with a traceback and exit 1. It now prints `agent-guard scan: could not run git:` and the reason, and exits 2.
- **A wheel install guards only agent-guard's own files.** The hooks guarded the folder that holds the `agentguard` package. In a source checkout or the team install that folder is agent-guard's own, but a wheel puts the package in `site-packages`, so an agent's edit to any other installed Python module was refused as `guard-tamper`. When that folder has no `bin/agent-guard`, the hooks now guard the `agentguard` package and the `agent-guard` launcher instead, in the interpreter's scripts folder and in its user scripts folder (`pip install --user`). A launcher installed elsewhere, with `--prefix` or `--target`, is not guarded.

### Security
- **The guard files, verdicts and event log are protected outside the workspace too.** The PreToolUse hook dropped every finding, `guard-tamper` included, when the agent's working directory and the target were outside `enforce_paths` or inside `exclude_paths`. A team install with `--enforce-paths /srv/work` keeps the verdicts, refusal counters and event log in the agent's home, outside that workspace, so an agent working outside it could still delete its unresolved verdict, though 0.3.1 said these paths were guarded. 0.3.0 and 0.3.1 have this gap. `guard-tamper` now applies wherever the agent works; every other rule keeps the workspace scope, and `warn` mode still only logs.
- **A rejected `allow` entry's `until` stays out of the log.** 0.3.1 said `config-error` lines name a rejected entry by rule and path only, but the message for an invalid `until` still quoted the value, which can be free text. Both invalid-date messages now leave it out.

## [0.3.1] - 2026-12-04

### Added
- **Python 3.14** is tested in CI and listed in the package classifiers.

### Changed
- **Install instructions** in the README and on the website pin the release tag, `v0.3.1`, instead of `main`.
- **SECURITY.md:** response targets, scope, safe harbour, how to verify a release, and how the project protects itself.
- **CONTRIBUTING.md:** rules for test data and privacy, AI-assisted contributions, workflow changes, commits and licensing. The pull request template asks about AI assistance, test data and workflow changes.
- **CODEOWNERS** also covers `.github/` and `SECURITY.md`.
- **The docs match the code.**
  - The runner scan is described as it is: it applies the content rules and the rules about test, gate and guard files, while the shell and claim rules run only in the hooks. The README's CI example checks out with `fetch-depth: 0`, which the scan needs.
  - The README says guarded builds run with Claude Code, shows the refusal message in full, says content rules check only added lines while the test, gate and guard rules also look at removals and touched files, and it states the guarded-build acceptance conditions as `docs/CONTRACTS.md` does.
  - `docs/ADDING-RULES.md` says claim examples are plain text (a `{path, text}` case crashed the self-test), and that the test suite, not `rules check`, requires a `source` on core rules.
  - `docs/DEPLOY.md` has a configuration reference: where the policy file is found, and every key. The README says which exceptions carry an expiry, a reason and an approver (`allow` entries) and which don't (`disabled_rules`).
  - The deployment prerequisites ask you to review the release you install, say that the installer needs both clients and rolls back without one, name `/usr/bin/bwrap`, say Node is needed only for contracts that use `{node}`, and describe the package swap as the two renames it is.
  - `docs/DEPLOY.md` no longer calls the install one transaction: a failed proof rolls back only the hook registrations, not the package or the policy. It says that a hook starting between the two renames can't open its script and exits 2, which the clients read from a PreToolUse hook as a refusal.
- **PyPI warning.** The README and `SECURITY.md` say that the `agent-guard` package on PyPI is a different project, and that agent-guard installs only from this repository, by tag.
- **Questions and ideas go to GitHub Discussions.** `SUPPORT.md` says so, and the issue chooser's "Questions and ideas" link opens Discussions instead of `SUPPORT.md`, which didn't say where to ask.
- **Conduct reports and the trust model are stated plainly.**
  - `CODE_OF_CONDUCT.md` keeps private vulnerability reporting as the private channel, and says to start the title with "Conduct:" and that such reports are handled as conduct reports, not advisories. `SECURITY.md` says the same. It names one maintainer, as `SECURITY.md` does.
  - `SECURITY.md` says where the tamper boundary is: in the team install, the root-owned parts (the package, the policy, the rule packs and the registrations), not the verdicts, counters and event log, which are written as the agent's user. In the one-developer setup the hooks guard against an agent's shortcuts, not against deliberate tampering with the developer's own rights.
  - The release verification commands download the file before checking it.

### Fixed
- **Subagents are judged on their own work.** Claude Code's SubagentStop, which the team install registers, was judged against the main session's transcript and shared the main session's refusal count and verdict, so a subagent's backed claim could be refused and a later clean main stop marked its unresolved verdict resolved. The hook now reads `agent_transcript_path` and keeps a counter and a verdict per subagent, which `verdicts --session` lists. An event without that path passes and is logged as not judged. The README's one-developer setup now registers SubagentStop too.
- **Allow entries expire on Python 3.11+ too.** `until` must be written `YYYY-MM-DD`, and it is compared as a date. Python 3.11 and later also accept dates such as `20260101` and `2026-W01-1`, which, compared as text, never expired.
- **A `warn` claim rule only logs.** At the Stop hook, a claim found by a `warn`-mode rule counted toward the refusal limit, and once the limit was reached it produced an unresolved verdict and a message to the user. Now only `block`-mode findings count; `warn` findings are logged.
- **The hooks fail open on any unreadable event.** An event that was JSON but not an object (`[]`, `null`) crashed the hook with a traceback and exit 1, and unparseable JSON was let through without a log line. Both now exit 0 and log an error line that holds none of the payload.
- **`rules check` rejects duplicate rule ids** within a pack and across the packs it checks, the built-in rules and the packs already loaded. It used to report a pack with two rules of the same id as OK, and it no longer flags the core pack's own ids as duplicates when given a relative path to it. It reads a pack named twice once, a checked pack stands in for the installed pack with the same file name (so a staged copy can be checked before it is installed), and the error names the pack that already has the id.
- **`scan` reports a missing base in one line.** When the base wasn't in the clone, as in a shallow CI checkout, `scan` crashed with a traceback. It now prints one error line, `git diff BASE...HEAD failed:` and git's reason, and exits 2. When the base is missing or shares no history with HEAD, the line adds that the checkout needs `fetch-depth: 0`.
- **`prove --allow-missing` needs one proved client.** With no client installed it passed and exited 0, though nothing was proved. It now fails unless at least one client is proved.
- **`replay --rule` covers the built-in rules.** It filtered only the pack rules, so built-in rules such as `masked-exit` were reported whatever `--rule` named, and an unknown id was accepted silently. It now limits every rule, and an unknown id is an error.
- **`replay` reads each transcript once.** With the default empty `--pattern`, its file pattern held two `**` parts, which matched the same transcript several times and inflated every count. It still reads transcripts directly in `--projects`.
- **`log` and `state_dir` are validated.** A value that isn't a path, such as `"state_dir": 5`, made every stop fail open, or crash with a traceback for `log`. Each now falls back to its default and is reported, like the other settings.

### Security
- **A subagent's log lines carry its agent id,** and the docs that list the log's fields name it.
- **`config-error` log lines name a rejected `allow` entry by rule and path only.** They used to copy the entry's JSON, including the free-text `reason` and `approved_by`.
- **Agents can't remove their verdicts or the event log directly.** The team install keeps verdicts, refusal counters and the event log in the agent's home, and the hooks didn't guard them. In `enforce` mode an agent that ran out of refusals could delete its unresolved verdict, and `verdicts` then reported the session as complete. 0.3.0 has the same gap. `state_dir` and the log file are now guarded paths, so the hooks refuse edits and commands that change them; reading them is allowed. They are still written as the agent's user, so `SECURITY.md` and `docs/DEPLOY.md` now say they are not a tamper-proof record.
- **The event log holds hashes, not claim text.** The `stop-persisted` line, written when an unbacked claim reaches the refusal limit, logged up to 200 characters of each finding's text. It now logs a hash, like every other line. The docs now also name the host, session id, working directory and tool that each line carries.
- **Release provenance.** A release workflow builds the wheel and sdist from the published tag (refusing a commit that isn't on `main`) in a job with a read-only token. A second job signs build provenance for them (GitHub artifact attestations) and attaches them with a `SHA256SUMS` file.
- **Hash-pinned build tools.** CI and releases install `build` and `setuptools` only from `.github/build-requirements.txt`, and build without isolation, so their builds fetch nothing unpinned.
- **Least-privilege workflows.** Write permissions are granted per job, and checkouts no longer keep credentials.
- **Dependabot** now also updates the build tools (with the `uv` updater, which keeps the universal lock), and waits 7 days before proposing a new version.
- **A hidden-text test** (`tests/test_hidden_text.py`) fails on bidirectional controls, invisible fillers, zero-width, control and tag characters, lone carriage returns and stacked variation selectors in tracked files and file names, and on non-ASCII Python identifiers.

## [0.3.0] - 2026-11-26

The first public release. Versions 0.2.0 and 0.1.0 below were internal and never published.

### Added
- **Packaging.** `pyproject.toml` with an `agent-guard` console script and the core rule pack as package data. `python -m agentguard` also works.
- **Open-source project files.**
  - Licensing: Apache-2.0 `LICENSE` and `NOTICE`.
  - Community: `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md` (bypasses count as vulnerabilities) and `SUPPORT.md`.
  - GitHub templates: issue templates for false positives, missed shortcuts and bugs, a pull request template, and `CODEOWNERS`.
  - Automation: a CI workflow on Python 3.10 and 3.13 that also builds and installs the package. Draft pull requests skip it.
  - Dependency updates for the workflow's actions.
- **A project website** at https://ravenrepo.github.io/agent-guard/. GitHub Pages publishes it from `site/` when it changes on `main`. It carries search, social and schema.org metadata, linked to the author.
- **`CITATION.cff`**, so GitHub shows a "Cite this repository" box.
- **Sponsorship.** A `FUNDING.yml` adds the repository's Sponsor button, and the README and package metadata link to GitHub Sponsors.
- **A `check_wrappers` policy setting** for project scripts that run another check (for example a lock or queue wrapper). The command they wrap decides what kind of check it is.

### Changed
- **Project-neutral defaults.**
  - No project-specific program names remain in the shell analysis.
  - `repo-copy` recognises a repository by a real `.git`, not by path names.
  - `shortcut-unreferenced` accepts any issue key (`ABC-123`), `#123`, a plan step or an ADR.
  - Rule sources describe the finding without naming the codebase it came from.
- **Child processes run the same copy of agent-guard,** whether it is a checkout, an installed tree or a package. This covers the MCP server for guarded builds and the hooks in disposable proofs.

### Removed
- The example contract that depended on a private repository. The self-contained classifier example remains.

## 0.2.0 - 2026-11-26

These changes answer an independent review of the earlier hooks prototype, which asked for changes before any rollout in `warn` mode. Each of its findings also applied to agent-guard.

- **Activation is proven with the real clients.**
  - `agent-guard prove` runs Claude Code and Codex in fresh profiles against scripted models on loopback, and asserts that both the PreToolUse and the Stop hook logged.
  - For Codex it also asserts that the hooks are listed as managed and enabled.
  - Codex hooks are now registered as system hooks (`/etc/codex/hooks.json`), which Codex trusts by policy. User hooks stay untrusted and are skipped.
  - `--disposable enforce` tests blocking without touching the host.
- **The installer is a transaction.** It is rewritten in Python. It installs from a root-owned staging copy and writes every file atomically; either both registrations are written or neither is.
  - **Rollback:** a failed proof rolls back the registrations.
  - **Originals:** each registration file's original content, or its absence, is recorded on first touch, and a reinstall never overwrites that record.
  - **Undo** removes only agent-guard's entries, and deletes a file it created once nothing else is left in it.
  - **Mode and log:** the summary prints the effective mode, and the log goes to `/var/log/agent-guard`, after the root check.
- **Runner parity.** `scan` applies the same path policy as the hooks to added, modified, deleted and renamed files: guard files, gate configuration, the builder test lock, and removed tests. `--role builder` applies a role.
- **Claims are matched to checks, and only observed exit statuses count.**
  - A tests claim needs a test run, a typecheck claim a typecheck, and so on. Log text no longer counts as evidence, and neither does a check piped into a filter without `pipefail`.
  - Unbacked claims are refused up to `stop_blocks` times; after that the session's verdict is recorded as unresolved, and `agent-guard verdicts` reports it to the controller.
  - On exit 0 the Stop hook prints JSON, as Codex requires.
- **The policy is validated.**
  - An `allow` entry needs a rule, a path, a real calendar date, a reason and an approver.
  - An invalid mode falls back to `enforce`.
  - Roles are assigned by path in the policy, and the environment can only add the builder role.
  - The system policy wins over `AGENT_GUARD_CONFIG`, and registrations pin it with `--config`.
- **Repository detection** requires a real `.git` (a directory with `HEAD`, or a `gitdir:` file). A stray `/tmp/.git` no longer turns scratch files into product code.
- **Replay** reports refused tool calls separately from rule hits, filters turn ends to the same window, and accepts `--role`.

## 0.1.0 - 2026-11-26

The first internal version. It combines two prototypes built on 2026-11-26: one for the hooks, and one for guarded builds.

**From the hooks prototype**
- Hooks for Claude Code and Codex: refusals before each tool call, and a check of success claims when the agent stops.
- The runner-side diff scan.

**From the guarded-build prototype**
- The three-tool builder, sandboxed behaviour probes, failure controls, and the exact-commit landing check.

**Changes made while combining them**
- **One rule engine.** Its pattern rules live in JSON packs. Each rule carries fault and clean examples, and `selftest` and `rules check` run them. Extra packs can add rules, but can't replace core ones. Rules can run in `warn` mode.
- **Guarded builds use the full content rules,** not the earlier three-rule screen.
- **A sandbox-aware bypass found in an earlier review is closed.**
  - The new `sandbox-probe` rule refuses checks on `PATH`, `HOME`, the working directory, `/.dockerenv` and fixed mount paths.
  - Each contract gets a randomised, ordinary-looking layout with a normal `PATH`. This is contract format 2, with `{src}`, `{checks}` and `{node}` placeholders.
- **`agent-guard replay`** measures a rule against recorded sessions before enforcing it.
- **A system install** with root-owned files, managed Claude settings, warn mode by default, a planted-fault proof and undo.

[Unreleased]: https://github.com/RavenRepo/agent-guard/compare/v0.3.4...HEAD
[0.3.4]: https://github.com/RavenRepo/agent-guard/releases/tag/v0.3.4
[0.3.3]: https://github.com/RavenRepo/agent-guard/releases/tag/v0.3.3
[0.3.2]: https://github.com/RavenRepo/agent-guard/releases/tag/v0.3.2
[0.3.1]: https://github.com/RavenRepo/agent-guard/releases/tag/v0.3.1
[0.3.0]: https://github.com/RavenRepo/agent-guard/releases/tag/v0.3.0
