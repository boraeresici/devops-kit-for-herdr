#!/bin/sh
# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
# Install verified hdk library skills into skillshare. See scripts/install.py.
exec python3 -E -B "$(cd "$(dirname "$0")" && pwd)/install.py" "$@"
