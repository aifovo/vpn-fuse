#!/usr/bin/env bash
# Audit what Git would publish: flags junk paths, possible secrets and large files.
# Works on a repository with no commits yet. Requires only git.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

# Everything Git would publish right now: tracked/staged files plus untracked files
# that are not ignored.
list_files() {
  {
    git ls-files
    git ls-files --others --exclude-standard
  } | sort -u
}

files=$(list_files)
if [ -z "$files" ]; then
  echo "Nothing to publish: no tracked or untracked files."
  exit 0
fi

count=$(printf '%s\n' "$files" | wc -l | tr -d ' ')
echo "Files that would go to GitHub: $count"
echo

fail=0

junk=$(printf '%s\n' "$files" | grep -E \
  '(^|/)(node_modules|__pycache__|\.venv|venv|dist|build|\.pytest_cache|\.ruff_cache|\.mypy_cache|\.idea|\.vscode|drafts?)/|(^|/)\.DS_Store$|(^|/)Thumbs\.db$|\.pyc$|\.log$' \
  || true)
if [ -n "$junk" ]; then
  echo "!! Suspicious files (add them to .gitignore):"
  printf '%s\n' "$junk" | sed 's/^/   /'
  fail=1
  echo
fi

secrets=$(printf '%s\n' "$files" | grep -E '(^|/)(\.env|secrets?/)|\.(pem|key|p12)$' \
  | grep -v '\.env\.example$' || true)
if [ -n "$secrets" ]; then
  echo "!! Possible secrets (must not be published):"
  printf '%s\n' "$secrets" | sed 's/^/   /'
  fail=1
  echo
fi

echo "Largest files:"
while IFS= read -r f; do
  [ -f "$f" ] && printf '%10s  %s\n' "$(du -h "$f" | cut -f1)" "$f"
done <<< "$files" | sort -rh | head -10
echo

big=$(while IFS= read -r f; do
  [ -f "$f" ] || continue
  size=$(wc -c < "$f" | tr -d ' ')
  if [ "$size" -gt 5242880 ]; then
    printf '%s\n' "$f"
  fi
done <<< "$files")
if [ -n "$big" ]; then
  echo "!! Files larger than 5 MB (consider GitHub Releases instead):"
  printf '%s\n' "$big" | sed 's/^/   /'
  fail=1
  echo
fi

if [ "$fail" -ne 0 ]; then
  echo "Result: fix the items above before publishing."
  exit 1
fi
echo "Result: OK, nothing suspicious."
