#!/bin/sh
# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
#
# Installs the pinned skillshare CLI (scripts/pins.json) used by the scan pipeline into
# ${HDK_TOOLS:-$HOME/.local/share/hdk}/skillshare/bin/skillshare. The release tarball's
# sha256 must match the pin; only the binary is extracted. This does not touch a
# skillshare you use on the desktop. Needs: curl, tar, python3.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
pins="$here/pins.json"
os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$(uname -m)" in x86_64|amd64) arch=amd64;; arm64|aarch64) arch=arm64;; *) echo "install-skillshare: unsupported CPU" >&2; exit 1;; esac
read_pin() { python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1]))["skillshare"]; a=d["assets"].get(sys.argv[2]); print(d["repo"], d["tag"], a[0], a[1]) if a else sys.exit(1)' "$pins" "${os}_${arch}"; }
pin=$(read_pin) || { echo "install-skillshare: no pinned asset for ${os}_${arch}" >&2; exit 1; }
set -- $pin; repo=$1; tag=$2; asset=$3; want=$4

dest="${HDK_TOOLS:-$HOME/.local/share/hdk}/skillshare"
[ -e "$dest" ] && { echo "install-skillshare: $dest exists; remove it to reinstall" >&2; exit 1; }
umask 077
mkdir -p "$(dirname "$dest")"
tmp=$(mktemp -d "$(dirname "$dest")/.skillshare-XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

curl -fsSL --proto '=https' --tlsv1.2 --max-filesize 104857600 -o "$tmp/$asset" "$repo/releases/download/$tag/$asset"
got=$(python3 -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$tmp/$asset")
[ "$got" = "$want" ] || { echo "install-skillshare: sha256 mismatch for $asset" >&2; exit 1; }

mkdir "$tmp/x"
tar -xzf "$tmp/$asset" -C "$tmp/x" --no-same-owner --no-same-permissions skillshare
[ -f "$tmp/x/skillshare" ] && [ ! -L "$tmp/x/skillshare" ] || { echo "install-skillshare: binary missing" >&2; exit 1; }
mkdir -p "$tmp/out/bin"
mv "$tmp/x/skillshare" "$tmp/out/bin/skillshare"
chmod 755 "$tmp/out/bin/skillshare"
"$tmp/out/bin/skillshare" version >/dev/null
mv "$tmp/out" "$dest"
echo "install-skillshare: installed $tag at $dest"
