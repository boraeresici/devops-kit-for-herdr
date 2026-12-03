#!/bin/sh
# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
#
# Installs the pinned cosign binary (scripts/pins.json) used to sign releases in CI and to
# verify them on install (S3.2) into ${HDK_TOOLS:-$HOME/.local/share/hdk}/cosign/bin/cosign.
# The download's sha256 must match the pin. Needs: curl, python3.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
pins="$here/pins.json"
os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$(uname -m)" in x86_64|amd64) arch=amd64;; arm64|aarch64) arch=arm64;; *) echo "install-cosign: unsupported CPU" >&2; exit 1;; esac
read_pin() { python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1]))["cosign"]; a=d["assets"].get(sys.argv[2]); print(d["repo"], d["tag"], a[0], a[1]) if a else sys.exit(1)' "$pins" "${os}_${arch}"; }
pin=$(read_pin) || { echo "install-cosign: no pinned asset for ${os}_${arch}" >&2; exit 1; }
set -- $pin; repo=$1; tag=$2; asset=$3; want=$4

dest="${HDK_TOOLS:-$HOME/.local/share/hdk}/cosign"
[ -e "$dest" ] && { echo "install-cosign: $dest exists; remove it to reinstall" >&2; exit 1; }
umask 077
mkdir -p "$(dirname "$dest")"
tmp=$(mktemp -d "$(dirname "$dest")/.cosign-XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

curl -fsSL --proto '=https' --tlsv1.2 --max-filesize 209715200 -o "$tmp/cosign" "$repo/releases/download/$tag/$asset"
got=$(python3 -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$tmp/cosign")
[ "$got" = "$want" ] || { echo "install-cosign: sha256 mismatch for $asset" >&2; exit 1; }
mkdir -p "$tmp/out/bin"
mv "$tmp/cosign" "$tmp/out/bin/cosign"
chmod 755 "$tmp/out/bin/cosign"
"$tmp/out/bin/cosign" version >/dev/null 2>&1
mv "$tmp/out" "$dest"
echo "install-cosign: installed $tag at $dest"
