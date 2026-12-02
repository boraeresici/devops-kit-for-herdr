#!/bin/sh
set -eu
host="$1"
exec ssh -o BatchMode=yes "$host" journalctl -p err -n 200 --no-pager
