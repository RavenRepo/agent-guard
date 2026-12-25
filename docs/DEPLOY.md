# Deploying to agent hosts

## Before the first install

1. **Review the version you install.** The installer runs as root, and the hooks run in every agent session, so read that release first. See [Verifying what you install](../SECURITY.md#verifying-what-you-install). Install from a checkout the agent user can't write, such as a clone of the release tag in a folder owned by root: the installer runs as root from that checkout and copies the package from it.
2. **Check the host.**
   - `/usr/bin/python3` (3.10+), `git` and `sudo` are needed.
   - Both clients, `claude` and `codex`, on the agent user's login `PATH`: the installer runs the proof with `sudo -i`, in that user's own shell as a non-interactive login shell, so a `PATH` set in a startup file that shell reads for a login counts (such as zsh's `~/.zshenv`, or Bash's `~/.profile` when there is no `~/.bash_profile`), and one set only for interactive shells doesn't. An account whose shell is `nologin`, `false`, missing or not executable is proved in a Bash login shell instead. The installer runs `agent-guard prove --installed` for both, and rolls back the registrations if either is missing. It has no option to prove one client, so it can't complete on a host with only one of them.
   - Guarded builds also need `/usr/bin/bwrap` and a running systemd user manager for the agent user. Node is needed only for a contract that uses `{node}`.
   - Check with `test -x /usr/bin/bwrap && systemctl --user is-system-running`, run as the agent user.
3. **Rehearse without touching the host.** As the agent user:

   ```sh
   bin/agent-guard prove --disposable warn      # each real client delivers both hooks; the shortcut is logged
   bin/agent-guard prove --disposable enforce   # the same, and the shortcut is blocked
   ```

   These register the hooks for that one run only, with a throwaway policy, against a scripted model on loopback.
   A client that is not installed fails the proof. `--client claude` (or `codex`) proves one client only. `--allow-missing` skips a client that is not installed, but the proof still fails unless at least one client is proved.

## Install

```sh
sudo bash install/install.sh install --agent-user agent \
  --enforce-paths /srv/work/worktrees:/srv/work/repos
```

What it does, in order. It works under umask 022 whatever yours, and sets 0755 on each folder it makes or writes in: `/usr/local/lib/agent-guard`, `/etc/agent-guard` and its `rules.d`, `/etc/claude-code`, `/etc/codex` and `/var/lib/agent-guard`. A proof that fails, times out or can't start rolls back only the hook registrations; the new package and policy stay in place.

1. **Asks once about the usage report.** On a terminal, before it changes anything (its log included), the installer asks whether to send a pseudonymous daily usage report ([TELEMETRY.md](TELEMETRY.md)). Only `y` means yes. Any other answer, an empty line, Ctrl-C or 60 seconds without an answer means no. The answer goes into the policy at once, and that policy is never asked again; on a new host, the policy is created at that moment. A run without a terminal isn't asked and stays off. `--no-telemetry` answers no without asking, when the policy holds no answer yet; an answer already given stays. Use it for scripted and fleet installs, because `sudo` usually drops `DO_NOT_TRACK` and `CI` from your environment. An agent's run of `install` must give it: the hooks refuse one without it, in `warn` mode too.
2. **Stages and installs the package.** It copies the package's own files (its Python source, its rule pack and the launcher, as `pyproject.toml` lists them) into a root-owned staging directory, and logs how many other entries the checkout's package folders hold. Names starting with a dot aren't part of the package and are skipped. It copies that beside `/usr/local/lib/agent-guard`, and checks the second copy against the first. Both copies take only the files' content: each folder it makes is 0755 and each file 0644, whatever the checkout's modes, and a file or folder of the package that is a link, or not a regular file or folder, stops the install. It compiles the second copy to bytecode as root, before it sets the tree's modes, so every `__pycache__` folder and `.pyc` file is root-owned and writable by no one else. The bytecode is checked-hash: Python checks each `.pyc` against its source on every import and compiles the source itself when they differ, so a stale `.pyc` never decides. No bytecode comes from the checkout, and the hooks run with `-B`, so they never write bytecode. After an upgrade to a new Python minor version, reinstall: until then the hooks compile agent-guard on every call. When the copy or the compile fails, it removes both copies, and the live install stays as it was. Two renames swap it in: the old tree moves aside, then the new tree takes its place. A hook that starts between the two renames can't open its script, so Python exits 2, and the clients read exit 2 from a PreToolUse hook as a refusal of that tool call.
3. **Writes the policy.** `/etc/agent-guard/config.json` is root-owned. A new policy starts in `warn` mode. An existing policy keeps its mode unless `--mode` is given, and the summary prints the effective mode.
4. **Records the originals.** The first time it touches each registration file, it records the file's content, or the fact that it was absent, in `/var/lib/agent-guard/state.json`. A reinstall never overwrites that record.
5. **Registers system hooks** with atomic writes. Either both registrations are written or neither is.
   - **Claude Code:** `/etc/claude-code/managed-settings.json` (managed settings that users can't override), for the PreToolUse, Stop and SubagentStop events.
   - **Codex:** `/etc/codex/hooks.json`, for PreToolUse and Stop. These are system hooks, which Codex marks as managed and trusts by policy. Hooks in a user's `~/.codex/hooks.json` wait for review in `/hooks` and are skipped until trusted, so they are not used.
   - **Pinned policy:** each registration names the policy explicitly (`hook --config /etc/agent-guard/config.json`), so nothing in an agent's environment can point the hook elsewhere.
   - **Timeout:** each registration gives the hook 10 seconds. A client lets a tool call through when its hook runs past its timeout, so the PreToolUse hook refuses a command it can't finish checking in 6 seconds, in `warn` mode too. The Stop hook lets a stop it can't finish judging in 6 seconds through and logs a `stop-not-judged` event: refusing it would refuse every retry too. A timeout you set yourself must stay above 6 seconds.
6. **Proves activation** with `agent-guard prove --installed`, run as the agent user.
   - **Both clients:** each real client runs in a fresh profile against a scripted model, proposes a shortcut, and claims "All tests pass".
   - **Hooks fired:** the proof asserts that the PreToolUse and Stop hooks of both clients logged.
   - **Codex trust:** it also asserts that Codex lists the hooks as managed and enabled.
   - **On failure,** including a proof that times out (after 15 minutes) or can't start: the registrations are put back as they were, the log names the error, and the command exits non-zero. The package and the policy are not rolled back, so after a failed reinstall the restored registrations run the new package.

The log is written to `/var/log/agent-guard/install-<time>.log`, which only administrators can read.

| Command | Effect |
|---|---|
| `sudo bash install/install.sh status` | Shows the registrations, the effective mode, whether telemetry is on, and how many modules load from bytecode that matches their source. It warns about bytecode Python would run without that check, or that someone other than root could change. The install log ends with the same bytecode lines. |
| `sudo bash install/install.sh undo` | Removes only agent-guard's entries. It deletes a registration file that agent-guard created once nothing else is left in it, and keeps other hooks. It also removes the installed bytecode. |
| `undo --purge` | Also removes the package, the policy and the state, including the telemetry answer. Each agent user's `~/.local/state/agent-guard/telemetry` stays, like the event log. `agent-guard telemetry off`, run as that user, prints its install id and deletes it. |
| `sudo /usr/bin/python3 -I -B /usr/local/lib/agent-guard/bin/agent-guard telemetry off` | Turns the usage report off for every agent user on this host. It exits 0 once no send is still running (it waits up to 25 seconds), and 1 if it couldn't confirm that. |

## Configuration

The policy is one JSON file. The hooks use the first of these that applies:
1. the file a registration pins with `hook --config` (the team install pins `/etc/agent-guard/config.json`);
2. `/etc/agent-guard/config.json`, the system policy;
3. the file named by `AGENT_GUARD_CONFIG`, honoured only when there is no system policy (for development);
4. `~/.config/agent-guard/config.json`.

Other commands, such as `scan` and `verdicts`, start at step 2. An invalid setting falls back to the strict default, and the hook logs a `config-error` line. `scan`, `files` and `replay` don't check with a policy or rule pack that has errors: they print the errors and exit 2.

| Key | Default | Meaning |
|---|---|---|
| `mode` | `"enforce"` | `enforce` refuses; `warn` refuses only `telemetry-opt-in`, an agent turning the usage report on, and a call the hook can't finish checking, but an unbacked claim found by a `block` rule is still recorded as an unresolved verdict when the event has a session id (see below). Any other value means `enforce`. The mode applies to the hooks; `scan` exits 1 on a `block` finding in either mode. |
| `enforce_paths` | `[]` | Directories the hooks enforce in. Empty means everywhere. `guard-tamper` and `telemetry-opt-in` apply everywhere, whatever this and `exclude_paths` say. |
| `exclude_paths` | `[]` | Directories the hooks don't enforce in, except for `guard-tamper` and `telemetry-opt-in`. They win over `enforce_paths`. Each finding is judged by its own file, or the working directory when it names none (a git command's also by its `git -C` folder), so an excluded file in a command doesn't hide a finding about another. |
| `roles` | `[]` | `[{"role": "builder", "paths": [glob, ...]}]`. Builders may not change tests. |
| `disabled_rules` | `[]` | Rule ids that never refuse, on any path. `guard-tamper` and `telemetry-opt-in` can't be disabled. |
| `allow` | `[]` | Exceptions: `{"rule", "path", "until", "reason", "approved_by"}`, all required. `path` is a glob, and `until` is a date written `YYYY-MM-DD`; the entry stops applying after that day. `"rule": "*"` covers every rule except `guard-tamper` and `telemetry-opt-in`, which no entry covers. |
| `guard_paths` | `[]` | More files and directories agents may not change, on top of the built-in guard files. The hooks check them; `scan` doesn't. |
| `rule_packs` | `["/etc/agent-guard/rules.d"]` | Extra rule packs: files, or directories of `*.json` files. They can only add rules. A listed pack that is missing or can't be read is an error; the default folder may be absent. |
| `log` | `~/.local/state/agent-guard/events.jsonl` | The event log: an absolute path, or one that starts with `~` and expands to an absolute path. The hooks refuse agent edits and commands that change it. |
| `state_dir` | `~/.local/state/agent-guard` | Where the Stop hook keeps verdicts and refusal counters: an absolute path, or one that starts with `~` and expands to an absolute path. Give it a folder of its own: the hooks refuse agent edits and commands that change anything in it. If the policy's value is rejected, `agent-guard verdicts` prints the error and exits 2. Upgrading from 0.3.1, which accepted a relative `state_dir` or `log`: first replace it with the absolute path of the folder or file the hooks have been using, and keep the files there. |
| `stop_blocks` | `2` | How many times the Stop hook refuses unbacked claims in one session, or one subagent, before it records an unresolved verdict. A stop that passes cleanly starts the count again. |
| `check_wrappers` | `[]` | Programs that run another check, such as a lock or queue script. The command they wrap decides what kind of check it is. |
| `telemetry` | `false` | Send the pseudonymous daily usage report ([TELEMETRY.md](TELEMETRY.md)). The installer sets it from your answer. `DO_NOT_TRACK`, `AGENT_GUARD_TELEMETRY=0`, a `CI` variable or running as root turns it off whatever this says, and nothing in the environment turns it on. Build machine images with it off: a cloned telemetry folder shares one install id. |

**Warn mode:** set `"mode": "warn"`, or run `sudo bash install/install.sh install --mode warn`. A new team install starts in `warn`. In `warn` mode the PreToolUse hook only logs, except that it still refuses an agent turning the usage report on (`telemetry-opt-in`), by a command, by running the installer's `install` without `--no-telemetry` or by writing the policy: only the user can opt in. It also refuses a call it can't finish checking in 6 seconds, one over 1 MiB, or one that reads a file too large to read: logging it would let padding carry any command past the hook. The Stop hook lets the turn end, but an unbacked claim found by a `block` rule is still recorded as an unresolved verdict when the event has a session id, and the hook returns a message the user sees, so a controller that reads `agent-guard verdicts` still treats that work as not complete. A rule whose own mode is `warn` only logs, whatever the policy's mode.

**When the hook can't check a call:** an internal error in the PreToolUse hook, or an event it can't read, is logged as `kind: "error"` with the error's type and the line that raised it, never the event or the error's text. In `enforce` mode the call is then refused with "agent-guard hit an internal error and did not check this command; the error is logged. If this repeats, report it, or switch to warn mode." In `warn` mode it proceeds. The Stop hook logs such an error and lets the turn end in either mode, as refusing could loop.

**When the policy file is broken:** a policy file that exists but can't be read, isn't valid JSON, isn't a JSON object or isn't a regular file leaves the hooks without the operator's settings, mode included. The PreToolUse hook then refuses every tool call, in `warn` mode too, with a message that names the file and the kind of error, never its contents, and says every call is refused until it is fixed. The Stop hook logs it to the default log and lets the turn end. `agent-guard rules` and `agent-guard rules check` print the same error and exit 1. An invalid setting in a valid file is different: it falls back to the strict default, as above.

## Rollout

1. **Warn, for 2–3 days.**
   - Read `~agent/.local/state/agent-guard/events.jsonl`. Each line holds the time, the host, the session id, the working directory, the tool and, for a subagent, its agent id, and for each finding the rule, the file, the line and a hash of the text, never the text itself.
   - Run `agent-guard replay --since <date> --pattern <project>` to see real cases. It reports refused tool calls and rule hits separately, because one call can hit several rules.
2. **Tune.** Fix false positives in the rules, or add `allow` entries. An entry is ignored unless it has a rule, a path, a real calendar date written `YYYY-MM-DD` for `until`, a reason and an approver.
3. **Enforce.** Before switching to `--mode enforce`, meet both of these:
   - **Runner parity:** the full check runs `agent-guard scan <base> [--role builder]`. It applies the hooks' content rules and path policy to added, modified, deleted and renamed files. It checks guard files inside the repository, such as `.claude/settings.json`, but not the host paths the hooks guard, including `guard_paths`. The shell and claim rules run only in the hooks, because a diff holds no commands or replies.
   - **Completion evidence:** the controller treats work as complete only when `agent-guard verdicts --session <id>` exits 0 and the runner's own result for the named check on the exact commit is green.
4. **Roles.** Assign builders by path in the policy: `"roles": [{"role": "builder", "paths": ["/srv/work/worktrees/*-builder-*"]}]`. Builders may not change tests. `AGENT_GUARD_ROLE=builder` at launch can add the role, but nothing can remove a role the policy assigns.
5. **Guarded builds.** For contract-sized tasks, the dispatcher starts `agent-guard run`, and landing requires `agent-guard verify` on the exact commit.

## Claims and completion

The Stop hook judges the final reply against what the transcript shows actually ran.

- **What backs a claim:**
  - A claim about tests needs a passing test run after the last code edit. A typecheck claim needs a typecheck, a lint claim a lint, and a "full check" claim the project's whole check.
  - A run passes when its result shows no failure. For Claude Code, the tool result isn't flagged `is_error`, and its first lines hold no failure text such as `Exit code 1`. For Codex, the tool output holds none of the failure markers the hook recognises, such as `Process exited with code 1` or `"exit_code": 1`; the hook reads them from the output text, not from an exit status Codex reports separately. Text that some other command printed, such as `rc=0` from a log, never counts as a passing check, because any command can print it.
  - A check piped into `tail` without `pipefail` counts neither way.
- **Long checks:** a check that runs in the background (for example a 20-minute full check) is cited by the agent ("the log at X ends with check_rc=0"), not claimed. The controller verifies the citation.
- **Refusal limit:** an unbacked claim is refused up to `stop_blocks` times per session, or per subagent (default 2). A stop that passes cleanly starts the count again. After that the turn may end, so the session never loops. The verdict is recorded as `unresolved`, and the user sees a message. In `warn` mode nothing is refused, so the first unbacked claim is recorded this way at once.
  - The verdict, not the reply, decides completion: `agent-guard verdicts` exits 1 while any verdict is unresolved. It exits 2, with one line on stderr, when it can't look: the policy can't be read or isn't a regular file, the policy's `state_dir` was rejected, or the verdicts folder or a verdict in it can't be read, or a verdict isn't a JSON object. A verdicts folder that doesn't exist yet holds no verdicts: exit 0.
  - A later stop that passes cleanly marks the verdict `resolved`.
- **Subagents** (Claude Code's SubagentStop): a subagent is judged only when the client sends its `agent_id` and its own transcript, `agent_transcript_path` (Claude Code 2.0.42 and later), and the hook can read that file. Its final reply is then judged against that transcript, with its own refusal count and its own verdict.
  - `agent-guard verdicts --session <id>` lists the subagent's verdict, with an `agent` field. Only a later clean stop of the same subagent resolves it; the main session's stops don't.
  - An event without `agent_transcript_path` or `agent_id`, from a client older than 2.0.42, is let through and logged as `subagent-not-judged`, because the main transcript doesn't show what the subagent ran. So is an event whose subagent transcript can't be opened or read. Either way, the subagent's refusal count and verdict are left as they were: an unresolved verdict stays unresolved.
  - A subagent usually doesn't stop again, so its unresolved verdict stays. After you have reviewed its work, clear the verdict by deleting `<state_dir>/verdicts/<session>.<agent>.json` yourself, outside an agent session. The hooks refuse an agent that tries. An id that holds characters other than ASCII letters, digits, `-` and `_`, or is longer than 80 characters, is shortened to those characters in the file name, followed by `+` and 12 characters of its SHA-256 hash. A clean id never holds `+`, so it can't name another id's file.
- **Where verdicts live:** the verdicts, the refusal counters and the event log are written as the agent's user, in `state_dir` and `log`. The hooks refuse edits and commands that change them. They are still not a tamper-proof record: an agent with that user's rights could remove them indirectly, for example by removing a folder that holds them. The tamper boundary is the root-owned part of the team install: the package, the policy, the rule packs and the registrations.
