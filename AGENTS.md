# Instructions for coding agents

agent-guard guards AI coding agents: Claude Code and Codex hooks refuse shortcuts at edit time (skipped tests, silenced checkers, placeholder code, masked exit codes) and "all tests pass" without a passing check; `scan` checks a branch diff in CI; guarded builds accept a change only when a sandbox proves it. It runs inside other people's agent sessions and its installer runs as root, so every change is security-relevant.

## Layout

- `agentguard/`: the package. `cli.py` commands, `config.py` the policy, `files.py` path kinds, `rules.py` the rule engine and built-in rules, `rulepacks/core.json` the pattern rules, `shell.py` shell commands, `claims.py` success claims, `hook.py` the hooks, `scan.py` the runner scan, `broker.py` and `mcp.py` guarded builds, `prove.py` the activation proof. `usage.py` the hook's usage counts, `telemetry.py` the opt-in report sender and the `telemetry` commands.
- `install/`: the system installer. `bin/agent-guard`: the launcher.
- `tests/`: unittest suite, run by `tests/run.sh`. `scripts/check.sh`: CI's lint, self-scan and test checks.
- `docs/`, `site/`, `examples/classifier/` (the guarded-build fixture), `.github/workflows/`.

## Commands

```sh
scripts/check.sh                   # CI's lint, self-scan and test checks; needs uv
bash tests/run.sh < /dev/null      # the rule self-test and every test
cd tests && AGENT_GUARD_CONFIG=/nonexistent/x.json DO_NOT_TRACK=1 python3 -B -m unittest test_rules   # one module
bin/agent-guard rules check        # validate a rule pack and run its examples
bin/agent-guard scan origin/main   # the content and path rules over your branch
```

## Hard rules

- **Standard library only**, at runtime and in the tests, on Python 3.10+. Dev tools run through `uvx`, pinned in `.github/lint-requirements.txt`.
- **Only `agentguard/telemetry.py` connects beyond loopback**, only to the address it names, only when telemetry is on, and never from the hook process. The hook must not import it, and nothing in the environment may change the address. Tests use a server on 127.0.0.1.
- **A behaviour fix lands with a test that fails before the fix.** Never skip, weaken or delete a test to get green.
- **Never touch real client or guard configuration:** `~/.claude`, `~/.codex`, `~/.config/agent-guard`, `~/.local/state/agent-guard`, `/etc/agent-guard`, `/etc/claude-code`, `/etc/codex`. Never run the installer for real or with sudo; its tests use `--root` and temporary folders.
- **A pattern rule ships with `refuse` examples (the fault), `allow` examples (the clean twin) and a `source`**, and `bin/agent-guard rules check` passes. A built-in rule gets the same pair as tests.
- **No escape hatches in comments** (`# noqa`, `# type: ignore`): the guard's own rules refuse them. A lint ignore goes in `pyproject.toml` with its reason.
- **Imports go at the top of the module**, except to break a real import cycle, with a comment saying so.
- **Workflows** follow `CONTRIBUTING.md`: actions pinned to a commit SHA, least permissions, `persist-credentials: false`, no `pull_request_target`, no `${{ github.event.* }}` in `run:`.
- **Test data is synthetic:** no real secrets, people, hosts or paths.
- **Add a line under "Unreleased" in `CHANGELOG.md`.**
