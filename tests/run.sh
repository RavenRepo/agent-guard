#!/usr/bin/env bash
# Every check this repository has: the rule self-test, the unit, broker and launcher tests, the hidden-text check, the
# architecture check and the changelog check's own test.
set -euo pipefail
cd "$(dirname "$0")"
# On a host with agent-guard installed, the system policy overrides AGENT_GUARD_CONFIG, its rule packs add rules, and the
# clients' system settings and hooks reach the real clients test_prove starts. Hide every one of these folders that has
# anything in it (or can't be read), so the results don't depend on this host. Inside bwrap they are empty: no loop.
hide=()
for d in /etc/agent-guard /etc/claude-code /etc/codex; do
  if [ -d "$d" ] && { [ ! -r "$d" ] || [ -n "$(/bin/ls -A "$d")" ]; }; then hide+=(--tmpfs "$d"); fi
done
if [ ${#hide[@]} -gt 0 ]; then
  [ -x /usr/bin/bwrap ] || { echo "run.sh: this host has agent-guard or client system settings; hiding them from the tests needs /usr/bin/bwrap" >&2; exit 2; }
  exec /usr/bin/bwrap --dev-bind / / "${hide[@]}" -- bash "$PWD/run.sh" "$@"
fi
export AGENT_GUARD_CONFIG=/nonexistent/agent-guard.json
# No test run counts toward a real usage report; the telemetry tests that need it on clear this in their own processes.
export DO_NOT_TRACK=1
# An unclosed file is an error in every Python process the tests start, not only in the suite's own.
export PYTHONWARNINGS=error::ResourceWarning
python3 -B ../bin/agent-guard selftest
python3 -B -m unittest -v test_rules test_policy test_hooks test_installer test_broker test_launcher test_prove test_hidden_text test_architecture test_changelog_check test_telemetry
