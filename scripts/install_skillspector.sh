#!/bin/sh
# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
#
# Installs the pinned SkillSpector (scripts/pins.json) into its own folder, outside the
# repo: ${HDK_TOOLS:-$HOME/.local/share/hdk}/skillspector. No PyPI package is used: the
# source comes from the pinned commit and every dependency from its uv.lock (hashes),
# which must match the recorded sha256. Needs: git, uv, python3.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
pins="$here/pins.json"
get() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["skillspector"][sys.argv[2]])' "$pins" "$1"; }
repo=$(get repo); commit=$(get commit); lock_sha=$(get uv_lock_sha256); py=$(get python)

dest="${HDK_TOOLS:-$HOME/.local/share/hdk}/skillspector"
case "$commit" in *[!0-9a-f]*|"") echo "install-skillspector: bad commit in pins.json" >&2; exit 1;; esac
[ "${#commit}" -eq 40 ] || { echo "install-skillspector: commit must be 40 hex" >&2; exit 1; }
command -v uv >/dev/null || { echo "install-skillspector: uv not found (https://docs.astral.sh/uv/)" >&2; exit 1; }
want_uv=$(get uv)
have_uv=$(uv --version 2>/dev/null | awk '{print $2}')
[ "$have_uv" = "$want_uv" ] || { echo "install-skillspector: uv $want_uv required (found ${have_uv:-none}); pip install uv==$want_uv" >&2; exit 1; }

if [ -e "$dest" ]; then
  echo "install-skillspector: $dest exists; remove it to reinstall" >&2
  exit 1
fi
umask 077
mkdir -p "$(dirname "$dest")"
tmp=$(mktemp -d "$(dirname "$dest")/.skillspector-XXXXXX")
trap 'rm -rf "$tmp"' EXIT

# Same hardened git settings as quarantine_fetch: no user/system config, no hooks.
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0
git -c core.hooksPath=/dev/null init -q "$tmp/src"
git -C "$tmp/src" -c core.hooksPath=/dev/null -c protocol.allow=never -c protocol.https.allow=always \
    -c transfer.fsckObjects=true fetch -q --depth=1 --no-tags "$repo" "$commit"
git -C "$tmp/src" -c core.hooksPath=/dev/null -c advice.detachedHead=false checkout -q FETCH_HEAD
[ "$(git -C "$tmp/src" rev-parse HEAD)" = "$commit" ] || { echo "install-skillspector: commit mismatch" >&2; exit 1; }

actual=$(python3 -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$tmp/src/uv.lock")
[ "$actual" = "$lock_sha" ] || { echo "install-skillspector: uv.lock hash mismatch" >&2; exit 1; }

rm -rf "$tmp/src/.git"
mv "$tmp/src" "$dest"
# The venv records its own path, so it is created in place. --frozen installs exactly
# uv.lock (hash-checked) and never re-resolves. On failure nothing is left behind.
if ! (cd "$dest" && UV_PYTHON_PREFERENCE=managed uv sync -q --frozen --no-dev --no-config --python "$py") \
   || ! "$dest/.venv/bin/skillspector" --version >/dev/null; then
  rm -rf "$dest"
  echo "install-skillspector: dependency install failed" >&2
  exit 1
fi
echo "install-skillspector: installed $(get tag) ($commit) at $dest"
