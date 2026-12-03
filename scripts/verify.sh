#!/bin/sh
# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
# Verify a signed hdk library release: signature, lock, content, rollback. See scripts/verify.py.
exec python3 -E -B "$(cd "$(dirname "$0")" && pwd)/verify.py" "$@"
