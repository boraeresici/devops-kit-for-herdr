<!-- SPDX-FileCopyrightText: 2026 Bora Eresici -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Verifying a release

Each release `vX.Y.Z` has two files on its GitHub release page:

- `release-manifest.json`: the sha256 of **every file** of the tag checkout (installer, scripts,
  profiles, `library.lock`, `library/`), the release number and the commit.
- `release-manifest.sigstore.json`: a [Sigstore](https://www.sigstore.dev/) keyless signature of
  that manifest, made by `.github/workflows/release.yml` of this repository on the tag push.

## First install: check by hand, then run the verifier

A verifier from a checkout you have not verified yet could lie about itself, so the first check
uses cosign directly and ties your own clone to the signed commit **before anything from the
clone runs**. Install cosign yourself (for example from
[its releases](https://github.com/sigstore/cosign/releases), checking the binary against the
release's `cosign_checksums.txt`), then:

```sh
V=X.Y.Z   # the version you mean to install
git clone --branch "v$V" https://github.com/boraeresici/devops-kit-for-herdr hdk
# download release-manifest.json and release-manifest.sigstore.json of v$V into ~/hdk-release/
C=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["commit"])' ~/hdk-release/release-manifest.json)
env -u SIGSTORE_ROOT_FILE -u TUF_ROOT -u SIGSTORE_REKOR_PUBLIC_KEY -u SIGSTORE_CT_LOG_PUBLIC_KEY_FILE \
cosign verify-blob \
  --bundle ~/hdk-release/release-manifest.sigstore.json \
  --certificate-identity "https://github.com/boraeresici/devops-kit-for-herdr/.github/workflows/release.yml@refs/tags/v$V" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository boraeresici/devops-kit-for-herdr \
  --certificate-github-workflow-ref "refs/tags/v$V" \
  --certificate-github-workflow-trigger push \
  --certificate-github-workflow-sha "$C" \
  ~/hdk-release/release-manifest.json
# your clone must be exactly the signed commit, with nothing added
[ "$(git -C hdk rev-parse 'HEAD^{commit}')" = "$C" ] && [ -z "$(git -C hdk status --porcelain --ignored)" ] \
  && echo "clone is the signed commit"
```

Stop if any step fails. Only then run the verifier, which checks every file of the clone
against the manifest and records the release for rollback protection. Use a virtual
environment **outside** the clone (Homebrew and Debian Python refuse `pip install` otherwise):

```sh
python3 -m venv ~/.local/share/hdk/venv
~/.local/share/hdk/venv/bin/pip install --require-hashes --no-deps -r hdk/scripts/ci/requirements-ci.txt
sh hdk/scripts/install_cosign.sh                                      # pinned cosign, sha256-checked
~/.local/share/hdk/venv/bin/python -E -B hdk/scripts/verify.py --repo hdk --expect-release "$V" \
  --manifest ~/hdk-release/release-manifest.json \
  --bundle ~/hdk-release/release-manifest.sigstore.json
```

Keep the two downloaded files **outside** the clone: any file that is not in the manifest
(including `.DS_Store` or `__pycache__`) makes verification fail. After verification, do not
run git commands in the clone (its `.git` folder is not covered by the signature); upgrade with
a fresh clone.

## Install

After the first manual check, install profiles with the installer. It runs the same
verification itself before copying anything. It needs the venv from above (jsonschema and
the pinned packages from `requirements-ci.txt`) and an initialised skillshare (`skillshare init`):

```sh
~/.local/share/hdk/venv/bin/python -E -B hdk/scripts/install.py --profile core \
  --expect-release "$V" --skillshare "$(command -v skillshare)" \
  --manifest ~/hdk-release/release-manifest.json \
  --bundle ~/hdk-release/release-manifest.sigstore.json
skillshare sync
```

- Skills land in your global skillshare source (the folder `skillshare status --global` reports)
  under `hdk_devops/<id>`, each with `LICENSE.hdk` (upstream copyright line and licence text)
  and `HDK-PROVENANCE.txt`.
- A skill already at `hdk_devops/<id>` is replaced only if it is exactly what hdk installed
  there; anything you changed or added by hand stops the installer. skillshare's own security
  audit runs on every install and replace (the installer never passes `--force`); if it blocks,
  the previous version is put back.
- `--dry-run` verifies and prints the plan without recording or installing anything.
- The installer copies each skill to a private folder inside `~/.local/state/hdk/`, checks it
  against the signed content hash, installs from that copy and compares the result; the copy
  is deleted, so `skillshare update` cannot reinstall these skills. **Do not use
  `skillshare install`, `update` or the skillshare UI on `hdk_devops/` skills**: they bypass the
  signed pipeline. The only update path is a newer verified release.
- If an install stops halfway, already installed skills are recorded. Whatever skillshare left
  for a failed one is moved to `~/.local/state/hdk/rejected-*`, and on a failed upgrade the
  previous version is put back. Remove `rejected-*` and `replaced-*` leftovers there by hand
  after reading the message.
- `skillshare check` reports "local source not found" for `hdk_devops/` skills. That is
  expected: their install copy is deleted on purpose.

## Upgrades

Make a fresh clone of the new tag and run the installer you already trust (from the release you
verified before) against it: `old/scripts/install.py --repo new --profile … --expect-release
X.Y.Z --manifest … --bundle …`. It verifies the new release first.

## What is refused

1. **Signature**: anything but the exact identity above: another repository or fork, another
   workflow file, a branch instead of the tag, a manual (`workflow_dispatch`) run, another commit
   or another OIDC issuer.
2. **Tree**: a file added, removed or changed anywhere in the checkout, an executable bit
   flipped, a symlink, a hardlinked file, a setuid/setgid bit, or names that differ only in
   case (git is not used; `.git` is skipped).
3. **Lock**: a `library.lock` that is not the signed one, breaks its schema or rules (path,
   duplicates, yanked skills, `min_release`), or does not match `library/`.
4. **Rollback**: a release older than one already verified on this machine, or the same release
   with other contents (`~/.local/state/hdk/release-state.json`; set `XDG_STATE_HOME` to move it).
   A fresh machine has no record, so pass `--expect-release`. Releases older than 30 days warn;
   older than 90 days are refused unless `--allow-stale`, and so are dates in the future.

## Limits

- Verification needs network access to the Sigstore trust root (TUF) and Rekor.
- The signature proves which workflow ran from which commit, not who pushed the tag. Tags are
  restricted to the maintainer, releases need an approval in the `release` environment, and
  the account uses hardware-key 2FA. There is one maintainer (see SECURITY.md).
- GitHub repository and owner IDs are not part of the check (cosign has no option for them):
  if the repository name were ever freed and registered by someone else, their workflow
  would match. The repository will not be renamed or deleted.
