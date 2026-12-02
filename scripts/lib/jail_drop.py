# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Last step of the scanner jail (RT1-01): drop every privilege, then exec the command.

Runs inside the jail as the namespace root, after scan_jail.sh has built the mounts:
  1. brings "lo" up (the LLM relay needs 127.0.0.1; nothing else exists in this netns);
  2. sets resource limits (file size, open files, processes, no core dumps) and allows no
     user namespace below the one created in step 3;
  3. enters a second user + mount namespace, maps uid/gid 1000 there to the jail root, and
     switches to 1000: the mounts copied into the new namespace are locked, and the process
     has no capabilities, so "mount -o remount,rw" and new mounts fail with EPERM;
  4. sets no_new_privs and execs the command.
Uses only ctypes and the standard library (works on Python 3.10+, util-linux independent).
"""
import ctypes
import fcntl
import os
import resource
import socket
import struct
import sys

CLONE_NEWNS = 0x00020000
CLONE_NEWUSER = 0x10000000
PR_SET_NO_NEW_PRIVS = 38
UID = GID = 1000


def lo_up() -> None:
    s = socket.socket()
    try:
        flags = struct.unpack("16sh", fcntl.ioctl(s, 0x8913, struct.pack("16sh", b"lo", 0)))[1]  # SIOCGIFFLAGS
        fcntl.ioctl(s, 0x8914, struct.pack("16sh", b"lo", flags | 1))                              # SIOCSIFFLAGS
    finally:
        s.close()


def write(path: str, text: str) -> None:
    fd = os.open(path, os.O_WRONLY)
    try:
        os.write(fd, text.encode())
    finally:
        os.close(fd)


def main(argv: list) -> None:
    if not argv:
        sys.exit("jail_drop: no command")
    lo_up()
    # RT1-07: NPROC counts processes of the host uid, so leave room for the runner's own;
    # it bounds a fork bomb once capabilities are gone. Memory and disk exhaustion only fail the
    # (ephemeral) CI job, which is fail-closed; see planning/THREAT_MODEL.md.
    for res, value in ((resource.RLIMIT_FSIZE, 1 << 30), (resource.RLIMIT_NOFILE, 4096),
                       (resource.RLIMIT_CORE, 0), (resource.RLIMIT_NPROC, 2048)):
        resource.setrlimit(res, (value, value))
    # RT1 review issue 7: this unshare is the last user namespace allowed below the jail. The
    # limit is per user namespace and counts descendants, so the scanner cannot nest another one
    # (where it would hold full capabilities again, e.g. to mount a huge tmpfs).
    write("/proc/sys/user/max_user_namespaces", "1")
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0:
        sys.exit(f"jail_drop: unshare failed (errno {ctypes.get_errno()})")
    write("/proc/self/setgroups", "deny")
    write("/proc/self/uid_map", f"{UID} 0 1")
    write("/proc/self/gid_map", f"{GID} 0 1")
    os.setresgid(GID, GID, GID)
    os.setresuid(UID, UID, UID)  # non-root in its namespace: all capabilities are gone
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        sys.exit("jail_drop: no_new_privs failed")
    os.execvp(argv[0], argv)


if __name__ == "__main__":
    main(sys.argv[1:])
