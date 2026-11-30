#!/usr/bin/env bash
# Commit this project to the "zune-decomp" branch of the shared C:\repos\projects repo
# without touching the shared checkout or index (other sessions work in it on main).
# Uses a private index file and commit plumbing; .gitignore keeps Microsoft-derived
# files (firmware/, extracted/, decomp/, third_party/, ghidra/project/) out.
#   tools/commit.sh "message"     (message body read from stdin if "-")
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
top="$(git -C "$here" rev-parse --show-toplevel)"
rel="$(realpath --relative-to="$top" "$here")"
branch=zune-decomp
cd "$top"
export GIT_INDEX_FILE="$(git rev-parse --git-dir)/index-$branch"
parent="$(git rev-parse -q --verify "refs/heads/$branch" || git rev-parse main)"
old="$(git rev-parse -q --verify "refs/heads/$branch" || true)"
git read-tree "$parent"
git -c core.safecrlf=false add -A -- "$rel" 2>/dev/null
tree="$(git write-tree)"
if [ "$tree" = "$(git rev-parse "$parent^{tree}")" ]; then
  echo "nothing to commit"; exit 0
fi
msg="$1"; [ "$msg" = "-" ] && msg="$(cat)"
commit="$(printf '%s\n' "$msg" | git commit-tree "$tree" -p "$parent")"
git update-ref "refs/heads/$branch" "$commit" ${old:+"$old"}
git --no-pager log --oneline -1 "$branch"
git --no-pager diff --stat "$parent" "$commit" | tail -1
