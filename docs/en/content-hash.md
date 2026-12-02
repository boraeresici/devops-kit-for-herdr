# Content hash: `hdk-tree-v1`

Every skill in `library/` is identified by a canonical hash of its directory. The hash is
written to `library.lock` when the skill is approved and recomputed by `verify` and
`install` before anything is handed to skillshare. Reference implementation:
`scripts/lib/content_hash.py` (Python standard library only, POSIX: Linux and macOS).

## Algorithm
1. Open the root directory without following symlinks (`O_DIRECTORY | O_NOFOLLOW`).
   Walk the tree **through directory file descriptors** (`openat`-style: every child is
   opened relative to its parent's descriptor), never by re-resolving string paths.
2. Every entry must be a **regular file** or a **directory**. A symlink (including the
   root), device, FIFO or socket is an **error**; the tree is not hashed and must not be
   installed. Nothing is silently skipped.
3. **Names** (each path component) must match `^[A-Za-z0-9_.][A-Za-z0-9_.@+-]*$`
   (portable ASCII, so no Unicode normalization or case-folding tables are involved),
   be at most 255 characters, not end with `.`, not be `.`/`..`, not be `.git` in any
   case, and not be a Windows-reserved base name (`CON`, `PRN`, `AUX`, `NUL`,
   `COM1`–`COM9`, `LPT1`–`LPT9`, compared case-insensitively before the first `.`).
   Hidden files (leading `.`) are allowed and included.
4. **Collisions:** two paths (files or directories) that are equal after ASCII
   lower-casing are an error, so the result is the same on case-sensitive and
   case-insensitive filesystems.
5. Empty directories are not represented. A tree with **no files** is an error.
6. For each file compute `sha256(content)` (lowercase hex) and `mode`:
   `x` if any execute bit is set, otherwise `-`. Other permission bits, owners,
   timestamps and hardlink counts are ignored (the installer normalizes modes on copy).
7. Sort files by the ASCII bytes of their relative path (`/`-separated) and build one
   line per file:  `F` `\0` mode `\0` path `\0` sha256hex `\n`
   Names cannot contain NUL or `/`, and the hex digest has a fixed length, so the
   encoding is injective (`a/bc` and `ab/c` differ).
8. `digest = sha256("hdk-tree-v1\n" + all lines)`; the result is
   `sha256-tree-v1:<digest hex>`.

## Limits (errors when exceeded)
| Limit | Value |
|---|---|
| Files | 5,000 |
| Directories | 1,000 |
| Depth | 32 |
| File size | 10 MiB |
| Total size | 100 MiB |
| Name length | 255 |
| Path length | 1,024 |

## Race safety
Each child is opened with `O_NOFOLLOW` relative to its parent descriptor (directories also
with `O_DIRECTORY`, files also with `O_NONBLOCK` so a swapped-in FIFO cannot block). The
opened object is compared (`st_dev`, `st_ino`) with the entry seen during the walk, and a
file's size and mtime are compared before and after reading; any mismatch is an error.
Verification must still run on a copy the attacker cannot modify (the installer hashes its
own extracted copy).

## Test vector
A directory containing only `SKILL.md` with the content `hello\n` hashes to
`sha256("hdk-tree-v1\n" + "F\0-\0SKILL.md\0" + sha256hex("hello\n") + "\n")`.
More vectors: `tests/test_content_hash.py`.

## Versioning
The prefix names the algorithm. A future change gets a new prefix (`sha256-tree-v2`);
`verify` refuses prefixes it does not know.
