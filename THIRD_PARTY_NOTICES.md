# Third-party notices

Content under `library/` is copied from other projects and remains under its
original license. DevOps Kit for Herdr's own Apache-2.0 license does **not** replace their licenses.
Each vendored item keeps exactly the files of its approved upstream folder (their content hash
is signed). When the upstream licence file sits outside that folder, the licence text is in
`LICENSES/<id>.txt`, the copyright line in the table below and in `REUSE.toml`, any upstream
Apache-2.0 `NOTICE` file in `notices/<id>.txt`, and `scripts/install.py` writes them into
`LICENSE.hdk` (and `NOTICE.hdk` when present) plus `HDK-PROVENANCE.txt` next to every installed skill.

Only permissive licenses are accepted: MIT, Apache-2.0, BSD-2-Clause,
BSD-3-Clause, MPL-2.0 (MPL files stay under MPL at file level).

| Path | Upstream | Commit | License | Copyright |
|---|---|---|---|---|
| library/core/verification-before-completion | https://github.com/obra/superpowers | 22f0b463e7a5 | MIT | Copyright (c) 2025 Jesse Vincent |
