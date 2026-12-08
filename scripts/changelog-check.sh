#!/usr/bin/env bash
# A change to code needs an entry in CHANGELOG.md. Docs, the website, tests, other Markdown files and the issue and pull
# request templates don't; the skip-changelog label (SKIP_CHANGELOG=true) waives the entry for the rest.
#   scripts/changelog-check.sh BASE [HEAD]    checks the changes in BASE...HEAD (HEAD defaults to HEAD)
set -euo pipefail
base=$1
head=${2:-HEAD}
if [ "${SKIP_CHANGELOG:-}" = true ]; then
  echo "changelog-check: skipped: the pull request is labelled skip-changelog"
  exit 0
fi
# Without rename detection, code moved into docs/ counts as the code change it is.
mapfile -d '' changed < <(git diff -z --no-renames --name-only "$base...$head")
code=()
for path in "${changed[@]}"; do
  case $path in
    CHANGELOG.md) echo "changelog-check: CHANGELOG.md has an entry"; exit 0 ;;
    docs/* | site/* | tests/* | *.md | .github/ISSUE_TEMPLATE/*) ;;
    *) code+=("$path") ;;
  esac
done
if [ ${#code[@]} -gt 0 ]; then
  echo "changelog-check: these files change, but CHANGELOG.md doesn't. Add a line under [Unreleased], or label the pull request skip-changelog if no user notices the change:" >&2
  printf '  %s\n' "${code[@]}" >&2
  exit 1
fi
echo "changelog-check: no entry needed: only docs, tests or templates change"
