#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
# DCO check: every commit in BASE..HEAD (merges included) must carry a
# "Signed-off-by: <name> <author-email>" trailer whose email equals the commit
# author's email exactly. Fails closed on any git error.
# Usage: check_dco.sh <base-ref> <head-ref>
set -euo pipefail
base="${1:?base ref}"; head="${2:?head ref}"

# Capture first so a failing rev-list (bad ref, shallow clone) aborts under set -e.
commits="$(git rev-list "${base}..${head}")"
if [ -z "$commits" ]; then
  echo "DCO: no commits to check"
  exit 0
fi

clean() { printf '%s' "$1" | tr -d '\000-\037\177'; }

fail=0
while IFS= read -r sha; do
  [ -n "$sha" ] || continue
  email="$(git show -s --format='%ae' "$sha")"
  ok=0
  while IFS= read -r line; do
    line="${line%$'\r'}"
    # Literal (non-glob) suffix comparison: the trailer must end with "<author email>".
    if [ "${#line}" -gt "$(( ${#email} + 2 ))" ] && [ "${line: -$(( ${#email} + 2 ))}" = "<${email}>" ]; then
      ok=1
      break
    fi
  done < <(git show -s --format='%(trailers:key=Signed-off-by,valueonly,unfold)' "$sha")
  if [ "$ok" -ne 1 ]; then
    echo "::error::commit ${sha} has no Signed-off-by trailer for <$(clean "$email")> (use: git commit -s)"
    fail=1
  fi
done <<< "$commits"

[ "$fail" -eq 0 ] && echo "DCO: all commits signed off"
exit "$fail"
