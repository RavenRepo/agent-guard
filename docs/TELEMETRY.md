# The usage report

## In short

agent-guard can send its maintainer one usage report a day. The report is pseudonymous: it is tied to a random install id, not to you, your host or your code. It holds counts only. It is off unless you say yes.

## How you're asked

The installer asks once, on a terminal, before it changes anything (its log included):

```
agent-guard can send its maintainer one usage report a day. It is pseudonymous:
it is tied to a random install id (shown by `agent-guard telemetry status`),
and it holds counts only: how often the hooks ran and how fast, which built-in
rules fired, which built-in rules your policy turns off or excepts, failures,
and the agent-guard, Python and OS versions. Never code, paths, host names,
session ids or anything an agent wrote. Reports are kept 13 months.
Every field: https://github.com/RavenRepo/agent-guard/blob/v0.4.0/docs/TELEMETRY.md
Turn it off any time: agent-guard telemetry off, or DO_NOT_TRACK=1.
Send the daily usage report? Type y for yes; anything else, or no answer in 60 seconds, means no. [y/N]
```

- Only `y` or `yes`, in any case, turns it on. Any other answer, an empty line, Ctrl-D, Ctrl-C or 60 seconds without an answer means no.
- The answer goes into the policy (`"telemetry": true` or `false`) the moment you give it, so that policy is never asked again. On a new host, the installer writes the whole policy at that moment.
- A run without a terminal isn't asked and leaves telemetry off. So does a run with `DO_NOT_TRACK`, `AGENT_GUARD_TELEMETRY=0` or `CI` set.
- `--no-telemetry` answers no without asking, when the policy holds no answer yet: an answer already given stays. Use it for scripted and fleet installs. An agent must give it: the hooks refuse an agent's run of the installer's `install` without it, by `install.sh`, `installer.py` or the module however it is imported, in every folder and in `warn` mode too (the `telemetry-opt-in` rule). `undo` and `status` are unaffected.
- Installing with pip never asks and never turns it on.
- `agent-guard telemetry on` asks the same question, and only on a terminal. Only you can run it: the hooks refuse it from an agent in every folder, in `warn` mode too (the `telemetry-opt-in` rule), and no `disabled_rules` or `allow` entry in the policy exempts it. An agent may run only a plain `agent-guard telemetry status`, `off` or `send --dry-run`, or help or `agent-guard rules`; the hooks refuse any other command of an agent's that names agent-guard and the word `telemetry`, even in quoted text, and ask you to run it yourself. An agent's write to the policy that sets `telemetry` to true, or that the hooks can't read, is refused the same way.
- A second layer: inside an agent's session, `agent-guard telemetry on` refuses and the installer doesn't ask; run them from your own terminal, outside the agent. They tell a session by the variables the clients set on the commands their agents run:
  - Claude Code: `CLAUDECODE`, `CLAUDE_CODE_CHILD_SESSION` and `CLAUDE_CODE_ENTRYPOINT`. Claude Code's editor extensions set `CLAUDECODE` in their own terminals too, so use another terminal there.
  - Codex: `CODEX_THREAD_ID`, `CODEX_SESSION_ID`, `CODEX_TOOL_CALL_ID`, `CODEX_SANDBOX` and `CODEX_SANDBOX_NETWORK_DISABLED`.

  An agent can unset these variables, so this is defence in depth, not a guarantee: the hooks' `telemetry-opt-in` rule is the first layer. `status`, `off` and `send --dry-run` work the same inside a session.
- Operators may set `"telemetry": true` in the policy of machines they run.

## Turning it off

The first rule that matches decides:

1. `DO_NOT_TRACK` set to anything but empty or `0`: off.
2. `AGENT_GUARD_TELEMETRY` set to `0`, `false`, `off` or `no`: off. No value turns it on.
3. `CI` set to anything but empty, `0` or `false`: off.
4. Running as root: off.
5. Otherwise it is on only if the policy says `"telemetry": true`.

An environment variable acts on the processes started with it, so set it where your agents' sessions start.

`agent-guard telemetry off` writes `false` to the policy. As the folder's owner, it then prints your install id, waits up to 25 seconds for a send that is already running, and deletes your telemetry folder: the queued days, the install id and the send state.

- **Exit 0** means no telemetry byte will leave for that policy.
- **Exit 1** means telemetry is off, but a send that started earlier hadn't ended. At most that one report may still leave. Run `agent-guard telemetry off` again to confirm.

For a system policy, run `sudo /usr/bin/python3 -I -B /usr/local/lib/agent-guard/bin/agent-guard telemetry off`, the interpreter and options the hooks use. It turns the report off for every agent user on the host and waits for running sends to end; each agent user's own `agent-guard telemetry off` deletes their folder. `off` never contacts the server, so it works offline.

## What is sent

| Field | Example | What it is for |
|---|---|---|
| `schema` | `1` | The report's format. |
| `install_id` | `"82fda5f83f0cb2c8691916b9b0c0c954"` | Counting distinct installs. 32 random hexadecimal characters. |
| `os` | `"linux"` | The platform: `linux`, `darwin` or `other`. |
| `python` | `"3.13"` | The Python version, `3.10` to `3.14`, else `other`. |
| `policy.disabled` | `["stand-in-wired"]` | The built-in rules your policy turns off. |
| `policy.exceptions` | `{"type-escape": "1", "*": "3+"}` | The built-in rules your policy has unexpired `allow` entries for, counted as `1`, `2` or `3+`. |
| `days[].day` | `"2026-12-15"` | The UTC day the counts cover. |
| `days[].version` | `"0.4.0"` | The agent-guard release that counted them. A version with a part longer than 5 digits is sent as `other`. |
| `days[].calls` | `{"claude": {"pre": 42, "stop": 2}}` | How often each client's hooks ran: `claude`, `codex` or `unknown`, by event: `pre`, `stop` or `subagent_stop`. |
| `days[].latency_ms` | `{"pre": [90, 120]}` | How fast the hook ran, per event: the median and the 95th percentile, rounded to 5 ms. |
| `days[].rules` | `{"placeholder": [1, 0, 0, 0, 0]}` | How each built-in rule's hits were handled: refused, would refuse (a block rule in warn mode), logged (a warn rule), excepted (an `allow` entry or `disabled_rules`) and unresolved (a claim let through as an unresolved verdict). |
| `days[].fail_open` | `{"OSError": 1}` | Hook calls the guard couldn't check, by kind: `bad_event` (an event it can't read), `subagent_not_judged`, `stop_deadline` (a stop it couldn't judge within 6 seconds), an internal error's type (`OSError`, `KeyError`, `ValueError`, `TypeError`, `RecursionError`), or `other` for any other error. In `enforce` mode the PreToolUse hook refuses such a call; `warn` mode and the Stop hook let it through. |
| `days[].config_errors` | `0` | Calls that found an error in the policy or a rule pack. |
| `days[].features` | `{"scan": 1}` | How often `scan`, `prove` and guarded builds (`build`: `run`, `serve` and `verify`) ran. |

A report holds at most 7 entries, one per day and release, the oldest first; the rest wait in your telemetry folder for the next report. Counts are capped at 99999, feature counts at 999. Only the rules that ship with agent-guard are reported; your own rules' ids are never sent. The `policy` fields describe your policy when the report is sent, not on each day it covers.

A report from a test install, as `agent-guard telemetry send --dry-run` prints it:

```json
{
  "days": [
    {
      "calls": {"claude": {"pre": 42, "stop": 2}, "codex": {"pre": 13}},
      "config_errors": 0,
      "day": "2026-12-15",
      "fail_open": {},
      "features": {"scan": 1},
      "latency_ms": {"pre": [90, 120], "stop": [90, 90]},
      "rules": {"masked-exit": [1, 0, 0, 0, 0], "placeholder": [1, 0, 0, 0, 0], "type-escape": [0, 0, 0, 1, 0],
                "unbacked-claim": [2, 0, 0, 0, 0]},
      "version": "0.4.0"
    }
  ],
  "install_id": "82fda5f83f0cb2c8691916b9b0c0c954",
  "os": "linux",
  "policy": {"disabled": ["stand-in-wired"], "exceptions": {"type-escape": "1"}},
  "python": "3.13",
  "schema": 1
}
```

## What is never sent

- Paths, working directories, file names or extensions.
- Host names, user names, session ids, turn ids, agent ids or tool-use ids.
- Hashes, line numbers, or times finer than a UTC day.
- Code, commands, prompts, anything an agent wrote, or error messages.
- Your own rules' ids, and the reasons, approvers and paths of your `allow` entries.
- Model ids, mode history or milestones.
- The install id in a URL: it travels only in the report's body.

## When and how

At most once a day. The first hook call or feature use of a UTC day starts a background process, which sends the days that have ended. The hook never connects and doesn't wait for the send. The process posts one HTTPS request to `https://canontel.technobic.com/v1/report`, an address built into agent-guard: nothing in the environment changes it, and it ignores proxy settings and follows no redirect. A send gives up after 20 seconds. If the service refuses a report as malformed (HTTP 400, 411, 413 or 415), the entries it held are deleted, and `agent-guard telemetry status` shows the refusal as the last error. Days that couldn't be sent for any other reason, such as a busy or unreachable service, stay in your telemetry folder and are tried again the next day; a day older than 7 days is deleted unsent.

## See it yourself

- `agent-guard telemetry send --dry-run` prints the exact report the next send would post. It changes nothing and sends nothing.
- `agent-guard telemetry status` shows whether the report is on and which rule decided, the policy, your install id, the last send and the last error.

## Your install id

It is 32 random hexadecimal characters, created the first time telemetry counts something, or by `agent-guard telemetry on`. It identifies one telemetry folder: one per agent user on a system install. Copies that share a state folder share the id, and so does a machine image built with telemetry on, so build images with it off.

agent-guard reads the id only from a regular file you own that no one else can write, never through a link, as it does every file in the telemetry folder. If the id isn't such a file, or isn't 32 hexadecimal characters, nothing is sent, and after the next send `agent-guard telemetry status` shows why. `agent-guard telemetry off` then keeps the folder and says so, rather than delete an id it can't show you: copy the id if you need it, delete the file, and the next send makes a new one.

`agent-guard telemetry off` deletes the id, and the next yes creates a new one. A new id doesn't make your old and new reports unlinkable to someone who compares them; the maintainer doesn't try. If you may want your reports deleted, keep the id that `off` prints: it can't be recovered afterwards. Send it to privacy@technobic.com.

## Where it goes and for how long

- Reports are stored in the EU by our hosting and storage provider, which acts as our processor.
- Requests may be handled at the provider's locations worldwide, under its data processing terms and their transfer safeguards.
- Our report service doesn't log or store IP addresses. The provider sees your address to deliver the request and may keep it in its own security logs.
- Reports are deleted 13 months after they arrive, usually within a day after that.
- Totals may be published only for groups of at least 10 installs.

## Who is responsible, and your rights

- The controller is AgentGuard, reachable at privacy@technobic.com.
- The basis for processing is your consent, which you can withdraw at any time by turning the report off.
- You have the right to access your reports, to have them deleted, to withdraw your consent, and to complain to a data protection authority. Requests are answered within one month. Include your install id: without it, nothing can be found.
- To access your reports or have them deleted, email privacy@technobic.com with your install id. Turn the report off first, so nothing new arrives after the deletion.
