<!-- SPDX-FileCopyrightText: 2026 Bora Eresici -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Scanner calibration fixtures

**Do not install these skills.** `bad/` holds known-malicious *patterns* used to check that
SkillSpector and `skillshare audit` block them; `good/` holds benign skills to measure false
positives. The bad ones are made inert (each script exits on its first line, hosts use the
reserved `.invalid` TLD, destructive paths need an unset variable), but treat them as hostile text.
`tests/test_skill_fixtures.py` enforces these rules. Calibration results are recorded in S2.
