#!/usr/bin/env bash
# A change to code needs CHANGELOG.md changed too. Docs, the website, tests, other Markdown files and the issue and pull
# request templates don't; the skip-changelog label waives it for the rest.
#   scripts/changelog-check.sh BASE [HEAD]    checks the changes in BASE...HEAD (HEAD defaults to HEAD)
# The label, from the pull request event: EVENT_ACTION and EVENT_LABEL name a label just added or removed, and
# SKIP_CHANGELOG=true says the pull request's label list holds skip-changelog. An unlabeled event's list can still hold
# the label it removes, so an event for skip-changelog itself decides. Label names match in any case, as in Actions.
# Exit 0: passes; 1: code changes without CHANGELOG.md; 2: the changes can't be computed.
set -euo pipefail
base=${1-}
head=${2-HEAD}
label=${EVENT_LABEL:-}
case "${EVENT_ACTION:-}:${label,,}" in
  labeled:skip-changelog) skip=true ;;
  unlabeled:skip-changelog) skip=false ;;
  *) skip=${SKIP_CHANGELOG:-false} ;;
esac
if [ "$skip" = true ]; then
  echo "changelog-check: skipped: the pull request is labelled skip-changelog"
  exit 0
fi
fail() { echo "changelog-check: $*" >&2; exit 2; }
for rev in "$base" "$head"; do
  [ -n "$rev" ] || fail "a blank revision; pass the base and head commits"
  git rev-parse --verify --quiet "$rev^{commit}" > /dev/null || fail "no commit $rev here; fetch the history it is in"
done
git merge-base "$base" "$head" > /dev/null || fail "$base and $head share no history, so there is no change to check"
# Without rename detection, code moved into docs/ counts as the code change it is. A file, not a pipe, so git's exit
# status is seen.
diff=$(mktemp)
trap 'rm -f "$diff"' EXIT
git diff -z --no-renames --name-status "$base...$head" > "$diff" || fail "git diff $base...$head failed"
mapfile -d '' fields < "$diff"
code=()
for ((i = 0; i + 1 < ${#fields[@]}; i += 2)); do
  status=${fields[i]} path=${fields[i + 1]}
  case $path in
    CHANGELOG.md) [ "$status" = D ] || { echo "changelog-check: CHANGELOG.md is changed"; exit 0; } ;;
    docs/* | site/* | tests/* | *.md | .github/ISSUE_TEMPLATE/*) ;;
    *) code+=("$path") ;;
  esac
done
if [ ${#code[@]} -gt 0 ]; then
  echo "changelog-check: these files change, but CHANGELOG.md doesn't. Add a line under [Unreleased], or label the pull request skip-changelog if no user notices the change:" >&2
  printf '  %s\n' "${code[@]}" >&2
  exit 1
fi
echo "changelog-check: no code changes, so CHANGELOG.md needn't change"
