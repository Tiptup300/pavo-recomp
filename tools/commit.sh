#!/usr/bin/env bash
# Commit every change in this project's own repo (zune-decomp/.git, nested inside the
# shared C:\repos\projects folder). .gitignore keeps Microsoft-derived files out:
# firmware/, extracted/, decomp/, third_party/, ghidra/project/, ghidra/logs/.
#   tools/commit.sh "message"      ("-" reads the message from stdin)
set -euo pipefail
cd "$(dirname "$0")/.."
[ "$(git rev-parse --show-toplevel)" = "$(pwd -W 2>/dev/null || pwd)" ] || {
  echo "not the zune-decomp repo root" >&2; exit 1; }
git -c core.safecrlf=false add -A 2>/dev/null
if git diff --cached --quiet; then
  echo "nothing to commit"; exit 0
fi
msg="$1"; [ "$msg" = "-" ] && msg="$(cat)"
git commit -q -F - <<<"$msg"
git --no-pager log --oneline -1
git --no-pager diff --stat HEAD~1 HEAD | tail -1
