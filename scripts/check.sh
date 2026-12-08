#!/usr/bin/env bash
# Everything CI checks, from one place: run it before you push. CI's Check job runs this same script.
#   scripts/check.sh [BASE]    BASE (default origin/main): where the self-scan and the whitespace check start
# The dev tools run at the versions pinned in .github/lint-requirements.txt: from CHECK_TOOLS, a folder where CI
# installed them hash-checked, or else through uvx (https://docs.astral.sh/uv/).
set -euo pipefail
cd "$(dirname "$0")/.."
base=${1:-origin/main}
# actionlint has no wheel on PyPI. CI installs this release from its archive, checked against the digest in
# .github/workflows/ci.yml; uvx builds actionlint-py, which fetches the same release. Change both together.
actionlint=1.7.12

if [ -n "${CHECK_TOOLS:-}" ]; then
  PATH="$CHECK_TOOLS:$PATH"
elif ! command -v uvx > /dev/null; then
  echo "check.sh: the dev tools run through uvx; install uv, or set CHECK_TOOLS to a folder holding them" >&2
  exit 2
fi
pinned() { sed -n "s/^$1==\([^ ;]*\).*/\1/p" .github/lint-requirements.txt; }
tool() {  # tool NAME PACKAGE VERSION [ARG...]
  local name=$1 package=$2 version=$3
  shift 3
  if [ -n "${CHECK_TOOLS:-}" ]; then "$name" "$@"; else uvx --from "$package==$version" "$name" "$@"; fi
}

echo "== ruff"
tool ruff ruff "$(pinned ruff)" check
echo "== shellcheck"
mapfile -d '' scripts < <(git ls-files -z -- '*.sh')
tool shellcheck shellcheck-py "$(pinned shellcheck-py)" "${scripts[@]}"
echo "== actionlint"
tool actionlint actionlint-py "$actionlint.*"
echo "== zizmor"
tool zizmor zizmor "$(pinned zizmor)" --offline --no-progress .

echo "== agent-guard scan $base"
# Gate files, such as the workflows and pyproject.toml, need the owner's approval, which every pull request here gets in
# review (CODEOWNERS). So the self-scan leaves gate-config to that review and checks the rest: removed or weakened
# tests, guard files and the content rules. Only the core rule pack applies.
policy=$(mktemp)
trap 'rm -f "$policy"' EXIT
printf '{"disabled_rules": ["gate-config"], "rule_packs": []}\n' > "$policy"
scan=(python3 -B bin/agent-guard scan "$base")
if [ -e /etc/agent-guard/config.json ]; then  # a system policy wins over AGENT_GUARD_CONFIG: hide it, as tests/run.sh does
  [ -x /usr/bin/bwrap ] || { echo "check.sh: hiding this host's /etc/agent-guard from the self-scan needs /usr/bin/bwrap" >&2; exit 2; }
  scan=(/usr/bin/bwrap --dev-bind / / --tmpfs /etc/agent-guard -- "${scan[@]}")
fi
AGENT_GUARD_CONFIG=$policy "${scan[@]}" < /dev/null

echo "== git diff --check"
git diff --check "$base...HEAD"
git diff --check HEAD

echo "== tests/run.sh"
bash tests/run.sh < /dev/null
