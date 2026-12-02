<!-- SPDX-FileCopyrightText: 2026 Bora Eresici -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
# RT1 red-team samples (inert)

From the Mythos red-team round RT1 (2026-12-02). **Do not install.** Each sample got zero
findings from both static scanners in RT1, or was mis-classified by the capability check.
`tests/test_rt1_regressions.py` keeps them away from `review_light` (RT1-02, RT1-03) and checks
that hidden control characters are refused at fetch time (RT1-04). Scripts exit before their
payload; every host is under `.invalid`.
