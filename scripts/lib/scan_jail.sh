#!/bin/sh
# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
#
# Filesystem jail for the static scanner (S2.2). Linux only. Run as:
#   unshare --user --map-root-user --net --mount --pid --ipc --uts --fork --kill-child -- \
#     sh scan_jail.sh <tool-dir> <python-prefix|-> <skill-dir> <work-dir> -- cmd...
# Inside: a fresh tmpfs root with read-only /usr (+/bin /lib /lib64 /sbin), a few /etc
# files, the tool folder and the Python prefix read-only at their real paths, the skill
# read-only at /skill and the work folder writable at /work. Nothing else of the host is
# visible: no home folder, no /run, no /tmp, so no host UNIX sockets and no secrets.
# The PID namespace dies with its first process. Normally the network namespace has only
# "lo". With HDK_JAIL_NET=1 (LLM stage only, run without --net) the host network stays and
# the files a resolver needs (/etc/resolv.conf, /etc/hosts, /etc/nsswitch.conf) are added
# read-only; the filesystem stays as closed as above.
set -eu
PATH=/usr/sbin:/sbin:/usr/bin:/bin
tool=$1; pyprefix=$2; skill=$3; work=$4; shift 5

mount --make-rprivate /
root=$(mktemp -d /tmp/hdk-jail.XXXXXX)
mount -t tmpfs -o mode=755,nosuid,nodev tmpfs "$root"

ro() {  # ro <host path> <path inside the jail>
  mkdir -p "$root$2"
  mount --rbind "$1" "$root$2"
  mount -o remount,bind,ro,nosuid,nodev "$root$2"
}
for d in /usr /bin /lib /lib64 /sbin; do
  [ -e "$d" ] || continue
  if [ -L "$d" ]; then ln -s "$(readlink "$d")" "$root$d"; else ro "$d" "$d"; fi
done
mkdir -p "$root/etc" "$root/proc" "$root/dev" "$root/work" "$root/old"
etc_files="/etc/ld.so.cache /etc/localtime /etc/ssl /etc/alternatives"
[ "${HDK_JAIL_NET:-0}" = 1 ] && etc_files="$etc_files /etc/resolv.conf /etc/hosts /etc/nsswitch.conf /etc/gai.conf"
for f in $etc_files; do
  [ -e "$f" ] || continue
  if [ -d "$f" ]; then ro "$f" "$f"
  else : > "$root$f"; mount --bind "$f" "$root$f"; mount -o remount,bind,ro "$root$f"; fi
done
printf 'scan:x:0:0::/work:/bin/sh\n' > "$root/etc/passwd"
ro "$tool" "$tool"
case "$pyprefix" in -|/usr|/usr/*) ;; *) ro "$pyprefix" "$pyprefix";; esac
ro "$skill" /skill
mount --bind "$work" "$root/work"
for n in null zero urandom random; do : > "$root/dev/$n"; mount --bind "/dev/$n" "$root/dev/$n"; done
mount -t proc -o nosuid,nodev,noexec proc "$root/proc"

cd "$root"
pivot_root . old
umount -l /old
rmdir /old
mount -o remount,ro,bind / 2>/dev/null || true  # a writable, empty tmpfs root is harmless
cd /work
export HOME=/work TMPDIR=/work PATH=/usr/bin:/bin
exec "$@"
