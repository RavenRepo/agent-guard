#!/usr/bin/env bash
# Every check this repository has: the rule self-test, the unit, broker and launcher tests, and the hidden-text check.
set -euo pipefail
cd "$(dirname "$0")"
# On a host with agent-guard installed, the system policy overrides AGENT_GUARD_CONFIG and the system registrations reach
# the real clients test_prove starts. Hide them, so the results don't depend on what this host has installed.
hide=()
[ -e /etc/agent-guard/config.json ] && hide+=(--tmpfs /etc/agent-guard)
[ -e /etc/claude-code/managed-settings.json ] && hide+=(--tmpfs /etc/claude-code)
[ -e /etc/codex/hooks.json ] && hide+=(--tmpfs /etc/codex)
if [ ${#hide[@]} -gt 0 ]; then
  [ -x /usr/bin/bwrap ] || { echo "run.sh: this host has a system policy or client registrations; hiding them from the tests needs /usr/bin/bwrap" >&2; exit 2; }
  exec /usr/bin/bwrap --dev-bind / / "${hide[@]}" -- bash "$PWD/run.sh" "$@"
fi
export AGENT_GUARD_CONFIG=/nonexistent/agent-guard.json
python3 -B ../bin/agent-guard selftest
python3 -B -W error::ResourceWarning -m unittest -v test_rules test_policy test_hooks test_installer test_broker test_launcher test_prove test_hidden_text
