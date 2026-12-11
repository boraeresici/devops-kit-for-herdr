<!-- SPDX-FileCopyrightText: 2026 Bora Eresici -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Yank, Advisory, and Recovery Runbook (S3.4)

This runbook covers two incidents:
1. A previously approved skill in `library/` is found to be malicious or unsafe (**skill yank**).
2. The maintainer GitHub account or release pipeline is suspected compromised (**signing-identity recovery**).

Because Sigstore keyless certificates are short-lived and permanently recorded in Rekor, revocation is enforced **at the data layer** (`library.lock` `yanked[]` + `min_release`) combined with local rollback and freshness checks (`scripts/verify.py`).

---

## 1. Yanking a Skill (Maintainer)

1. **Remove the skill from the library:**
   - Delete `library/<profile>/<id>/` and any `notices/<id>.txt`.
   - Remove the skill from `skills[]` in `library.lock`, `THIRD_PARTY_NOTICES.md`, and `REUSE.toml`.
2. **Record the yank in `library.lock`:**
   - Append an entry to `yanked[]` naming both the `content_hash` and `(id, upstream_commit)` with a short, sanitized `reason` (never include exploit details until upstream is patched) and `yanked_at` (RFC3339 UTC).
   - If the skill poses a high-severity risk to existing installs, raise `min_release` to the new release version.
   - Update `sources.yaml`: set `status: yanked` for the affected source.
3. **Cut an emergency signed release:**
   - Bump `release` in `library.lock`, run `python3 scripts/verify.py --repo . --ci-presign` and `python3 scripts/ci/check_licenses.py`.
   - Push to `main`, create a signed tag (`git tag -s vX.Y.Z -m vX.Y.Z`), push the tag, and approve the `sign` job in the `release` environment.
   - Publish a GitHub Security Advisory naming the affected release(s), skill ID, and the fixed release version.

---

## 2. Auditing & Quarantining Installed Skills (Users)

After fetching the new release and its `release-manifest.json` + `release-manifest.sigstore.json`:

```sh
sh hdk/scripts/verify.sh --repo hdk --expect-release "$V" \
  --manifest ~/hdk-release/release-manifest.json \
  --bundle ~/hdk-release/release-manifest.sigstore.json \
  --installed
```

`--installed` verifies the release first, then audits `~/.local/state/hdk/installed.json` and `<skillshare-source>/hdk_devops/` for:
- **`YANKED`**: installed skill matches a `yanked[]` entry in the verified lock.
- **`BELOW_MIN_RELEASE`**: installed from a release older than `min_release`.
- **`TAMPERED`** / **`MISSING`**: on-disk folder differs from the recorded digest or disappeared.
- **`UNTRACKED`**: a folder exists under `hdk_devops/` that `hdk` did not install.

To automatically move yanked skills out of skillshare into `~/.local/state/hdk/yanked-*`:

```sh
sh hdk/scripts/verify.sh --repo hdk --expect-release "$V" \
  --manifest ~/hdk-release/release-manifest.json \
  --bundle ~/hdk-release/release-manifest.sigstore.json \
  --installed --quarantine-yanked
skillshare sync
```

---

## 3. Signing-Identity / Maintainer Account Compromise Recovery

If the maintainer GitHub account or repository is compromised, an attacker could push a tag and obtain a valid Sigstore keyless signature for a malicious commit.

1. **Contain immediately:**
   - Revoke active GitHub sessions, PATs, SSH keys, and OAuth apps; rotate hardware-key 2FA.
   - Inspect all tags (`git ls-remote --tags`), Releases, and `release` environment approvals; delete unauthorized releases/tags and record their commit SHAs.
   - Audit `.github/workflows/`, `scripts/ci/`, `scripts/verify.py`, `scripts/install.py`, and `library.lock` against your last known-good local commit.
2. **Invalidate compromised releases:**
   - Cut a clean release from a verified commit with `min_release` set to the new version, and add any unauthorized skill hashes to `yanked[]`.
   - Publish a GitHub Security Advisory explicitly listing compromised tag(s)/commit(s) and instructing users to:
     1. Perform a fresh clone of the clean tag and run the manual `cosign verify-blob` check in `docs/en/verify.md`.
     2. Run `verify.sh --installed --quarantine-yanked` and `skillshare sync`.
     3. Re-install affected profiles from the clean release.
