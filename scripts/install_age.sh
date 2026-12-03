#!/bin/sh
# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
#
# Installs the pinned age binary (scripts/pins.json) used to encrypt scan results to the maintainer key into
# ${HDK_TOOLS:-$HOME/.local/share/hdk}/age/bin/age. The release tarball's
# sha256 must match the pin; only the age binary is extracted. Needs: curl, tar, python3.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
pins="$here/pins.json"
os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$(uname -m)" in x86_64|amd64) arch=amd64;; arm64|aarch64) arch=arm64;; *) echo "install-age: unsupported CPU" >&2; exit 1;; esac
read_pin() { python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1]))["age"]; a=d["assets"].get(sys.argv[2]); print(d["repo"], d["tag"], a[0], a[1]) if a else sys.exit(1)' "$pins" "${os}_${arch}"; }
pin=$(read_pin) || { echo "install-age: no pinned asset for ${os}_${arch}" >&2; exit 1; }
set -- $pin; repo=$1; tag=$2; asset=$3; want=$4

dest="${HDK_TOOLS:-$HOME/.local/share/hdk}/age"
[ -e "$dest" ] && { echo "install-age: $dest exists; remove it to reinstall" >&2; exit 1; }
umask 077
mkdir -p "$(dirname "$dest")"
tmp=$(mktemp -d "$(dirname "$dest")/.age-XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

curl -fsSL --proto '=https' --tlsv1.2 --max-filesize 104857600 -o "$tmp/$asset" "$repo/releases/download/$tag/$asset"
got=$(python3 -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$tmp/$asset")
[ "$got" = "$want" ] || { echo "install-age: sha256 mismatch for $asset" >&2; exit 1; }

mkdir "$tmp/x"
tar -xzf "$tmp/$asset" -C "$tmp/x" --no-same-owner --no-same-permissions age/age
[ -f "$tmp/x/age/age" ] && [ ! -L "$tmp/x/age/age" ] || { echo "install-age: binary missing" >&2; exit 1; }
mkdir -p "$tmp/out/bin"
mv "$tmp/x/age/age" "$tmp/out/bin/age"
chmod 755 "$tmp/out/bin/age"
"$tmp/out/bin/age" --version >/dev/null
mv "$tmp/out" "$dest"
echo "install-age: installed $tag at $dest"
