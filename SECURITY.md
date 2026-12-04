# Security policy

agent-guard is a security control: it stands between a coding agent and the shortcuts the agent may take. A way to get around it is a vulnerability, even when no secret is exposed.

## Reporting a vulnerability

**Please don't open a public issue, discussion or pull request for a vulnerability.** Report it privately through **GitHub's private vulnerability reporting**: on this repository, open the Security tab and choose ["Report a vulnerability"](https://github.com/RavenRepo/agent-guard/security/advisories/new). Include:

- the version (`agent-guard version`), the client and its version;
- the smallest event JSON or command that reproduces it;
- what you expected, and what happened.

The same form takes code of conduct reports. Start their title with "Conduct:"; they are handled as conduct reports, not as advisories.

**What happens next:**

| Step | Target |
|---|---|
| We acknowledge the report | 3 working days |
| We confirm or decline it, with our reasoning | 10 working days |
| A fix is released | 90 days, sooner for a bypass that is easy to use |

We agree the disclosure date with you, publish a GitHub security advisory (with a CVE where one applies), and credit you unless you prefer otherwise. If a fix needs longer, we tell you why and agree a new date.

## In scope

- **Bypasses:** an edit, command or claim that a documented rule should refuse but doesn't, because of how the guard parses or scopes it. A pattern no rule covers yet is different: open a "Missed shortcut" issue for those.
- **Tampering:** a way for an agent to disable, redirect or weaken the hooks, the policy or the rule packs. In the team install, the root-owned parts (the package, the policy, the rule packs and the registrations) are the tamper boundary. The verdicts, refusal counters and event log are written as the agent's user: the hooks refuse direct edits and commands that change them, but they aren't a tamper-proof record, because an agent with that user's rights could still remove them indirectly. In the one-developer setup, the hooks and the policy are the developer's own files, so they guard against an agent's shortcuts, not against deliberate tampering by something with that account's rights.
- **Sandbox escapes:** a way out of the sandbox in guarded builds, or a way to make the broker accept a change whose behaviour wasn't proven.
- **Leaks:** secrets or file contents leaking into the event log. The log is meant to hold only rule ids, paths, line numbers and hashes, and each event's host name, session id, working directory, tool and, for a subagent, agent id.
- **Installer flaws:** anything in the installer that leaves a host less safe than before, or that can't be undone.
- **Supply chain:** a way to make this repository's workflows run untrusted code with write access, or to publish a release whose files don't match its tagged source.
- **Instructions aimed at agents:** text in this repository (rule packs, docs, examples, fixtures) that tells an AI agent reading it to weaken a guard, or hides content from human reviewers.

## Out of scope

- Shortcuts no rule covers yet (open a "Missed shortcut" issue), and false positives (open a "False positive" issue).
- Attacks that need the operator's account or root on the host. agent-guard treats the agent as untrusted; the operator who installs and configures it is trusted.
- Deliberate tampering, in the one-developer setup, by code that runs with the developer's own rights. Use the team install where that matters.
- Removing the verdicts, refusal counters or event log indirectly, with the agent user's own rights. The hooks refuse only edits and commands that change them; reading them is allowed.
- Scanner output without a demonstrated impact, missing best-practice headers on the project website, and denial of service against GitHub.

## Safe harbour

We won't pursue or support legal action against research done in good faith under this policy: you test against your own installation, avoid other people's data and systems, and give us reasonable time to fix before disclosing. If you're unsure whether something is in scope, ask through a private report first.

## Supported versions

Until 1.0, only the latest minor release receives security fixes.

| Version | Supported |
|---|---|
| 0.3.x | Yes |
| < 0.3 | No |

## Verifying what you install

agent-guard runs inside every agent session, and its installer runs as root, so check what you install:

- **Install `ravenrepo-agent-guard` from PyPI, or install from this repository by tag:** the `agent-guard` package on PyPI is a different project.
- **Remove a release from before 0.3.2 first:** up to 0.3.1 the package was named `agent-guard`, and it installs the same `agent-guard` command. Run `pipx uninstall agent-guard` before installing the new package with pipx, or `pip uninstall agent-guard` first in a shared virtual environment. Otherwise the command can stay on the old release while the new one is installed beside it. Afterwards, check that `agent-guard version` prints the version you verified.
- **Install a release, not `main`:** `pipx install ravenrepo-agent-guard==0.3.2`, `pipx install git+https://github.com/RavenRepo/agent-guard.git@v0.3.2`, or `git clone --branch v0.3.2`. PyPI never lets a published file be replaced. Release tags can't be moved or deleted, and no branch can be created with a `v` name that would shadow one. Installing from git builds the package on your machine, which fetches the current `setuptools` from PyPI.
- **Better: install a verified wheel.** From 0.3.1 on, the release workflow builds the wheel, the sdist and a `SHA256SUMS` file from the tag (only for a commit already on `main`) and signs their build provenance. From 0.3.2 on, the same run uploads the same wheel and sdist to PyPI, so a file from PyPI passes the same check. The commands below don't take that workflow's word for it. They check three things themselves and install only if all three hold:
  - the tagged commit is on `main`, so it went through review;
  - the file was built from exactly that commit;
  - `release.yml` signed it, for that tag, on a GitHub-hosted runner.

  ```sh
  v=<version>; f="ravenrepo_agent_guard-$v-py3-none-any.whl"
  sha=$(gh api "repos/RavenRepo/agent-guard/commits/v$v" --jq .sha) &&
    case "$(gh api "repos/RavenRepo/agent-guard/compare/$sha...main" --jq .status)" in
      ahead|identical) ;; *) echo "v$v is not on main" >&2; false ;; esac &&
    gh release download "v$v" --repo RavenRepo/agent-guard --pattern "$f" &&
    gh attestation verify "$f" --repo RavenRepo/agent-guard \
      --signer-workflow RavenRepo/agent-guard/.github/workflows/release.yml \
      --source-ref "refs/tags/v$v" --source-digest "$sha" --deny-self-hosted-runners &&
    pipx install "./$f"
  ```

  For 0.3.1, which predates the PyPI name, the wheel is `agent_guard-0.3.1-py3-none-any.whl`. To check the wheel from PyPI instead, replace the `gh release download` line with `pip download --no-deps --only-binary=:all: "ravenrepo-agent-guard==$v" &&`.

  `SHA256SUMS` is attested the same way. Run the same commands with `f=SHA256SUMS`, replacing the `pipx install` line with `sha256sum -c --ignore-missing SHA256SUMS`, so the checksums of whichever files you downloaded are checked only once their own attestation has passed.

## How the project protects itself

- **Accounts:** the maintainer account uses two-factor authentication.
- **The `main` branch:** changes arrive only by pull request, after CI passes, with linear history. Force pushes and deletion are blocked, and the rules apply to administrators too.
- **Release tags** (`v*`) can't be moved or deleted, only a maintainer can create one, and no branch may take a `v` name.
- **Releases:** the files are built by a job with a read-only token, from a tagged commit that must already be on `main`. A separate job, which runs no project code, signs their provenance and attaches them. A last job uploads the same files to PyPI through Trusted Publishing, with no stored token, and runs only after the maintainer approves the `pypi` environment.
- **Workflows:**
  - only GitHub-owned actions and PyPA's PyPI publish action, at one listed commit, are allowed, each pinned to a full commit SHA (enforced by a repository setting);
  - every job gets the least `GITHUB_TOKEN` permission it needs, and checkouts don't keep credentials;
  - no workflow runs on `pull_request_target`, or passes issue or pull request text to a shell or a model;
  - workflows from outside contributors run only after a maintainer approves them.
- **Dependencies:** agent-guard has no runtime dependencies. CI and releases install their build tools only from a hash-pinned list. Dependabot proposes version updates after a 7-day cooldown, so a hijacked release is usually caught and pulled first; security updates are not delayed.
- **Scanning:**
  - secret scanning with push protection;
  - CodeQL code scanning on every pull request;
  - a test that rejects hidden text in every tracked file and file name: bidirectional controls, invisible fillers, zero-width, control and tag characters, stacked variation selectors, and non-ASCII Python identifiers.
- **Review:** with one maintainer, GitHub can't require a second approval. The maintainer reads and merges every pull request by hand, and nothing merges automatically.
