#!/bin/sh
# Copyright (c) 2026 Gilles Chehade <gilles@poolp.org>
#
# Permission to use, copy, modify, and distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
# run.sh knfsd|ganesha|client|kdc

# workload.sh DIR exercises a mounted NFS file system the way programs
# use one and fails on the first difference from local semantics.
set -eu
d=$1/wl.$$
fail() { echo "FAIL: $*" >&2; exit 1; }
mkdir "$d"
cd "$d"

echo hello > a
[ "$(cat a)" = hello ] || fail read back
echo more >> a
[ "$(wc -l < a)" = 2 ] || fail append
chmod 640 a
[ "$(stat -c %a a)" = 640 ] || fail chmod
touch -d '2001-02-03 04:05:06' a
[ "$(stat -c %Y a)" = "$(date -d '2001-02-03 04:05:06' +%s)" ] || fail utimes

mkdir -p sub/deep/er
ln -s ../a sub/link
[ "$(readlink sub/link)" = ../a ] || fail readlink
[ "$(cat sub/link)" = "$(cat a)" ] || fail follow
ln a hard
[ "$(stat -c %h a)" = 2 ] || fail nlink
mv hard sub/deep/moved
[ -e sub/deep/moved ] && [ ! -e hard ] || fail rename
mkfifo sub/fifo
[ -p sub/fifo ] || fail mkfifo

dd if=/dev/urandom of=big bs=1M count=24 status=none
sum=$(sha256sum < big)
cp big big2
[ "$(sha256sum < big2)" = "$sum" ] || fail copy
truncate -s 1000 big2
[ "$(stat -c %s big2)" = 1000 ] || fail truncate

python3 - <<'PY'
import fcntl, os, errno
f = os.open("lockme", os.O_CREAT | os.O_RDWR, 0o644)
fcntl.lockf(f, fcntl.LOCK_EX, 100, 0)
pid = os.fork()
if pid == 0:
    g = os.open("lockme", os.O_RDWR)
    try:
        fcntl.lockf(g, fcntl.LOCK_EX | fcntl.LOCK_NB, 100, 0)
        os._exit(1)
    except OSError as e:
        os._exit(0 if e.errno in (errno.EAGAIN, errno.EACCES) else 2)
_, status = os.waitpid(pid, 0)
assert os.WEXITSTATUS(status) == 0, "conflicting lock granted"
fcntl.lockf(f, fcntl.LOCK_UN, 100, 0)
pid = os.fork()
if pid == 0:
    g = os.open("lockme", os.O_RDWR)
    fcntl.lockf(g, fcntl.LOCK_EX | fcntl.LOCK_NB, 100, 0)
    os._exit(0)
_, status = os.waitpid(pid, 0)
assert os.WEXITSTATUS(status) == 0, "lock not released"
PY

vers=$(awk -v m="$1" '$2 == m { print $4 }' /proc/mounts | tr , '\n' | sed -n 's/^vers=//p')
case $vers in
4.2)
	setfattr -n user.color -v blue a
	[ "$(getfattr --only-values -n user.color a)" = blue ] || fail getxattr
	getfattr -d a | grep -q user.color || fail listxattr
	setfattr -x user.color a
	! getfattr -n user.color a 2>/dev/null || fail removexattr
	fallocate -l 1M alloc
	[ "$(stat -c %s alloc)" = 1048576 ] || fail allocate
	dd if=/dev/urandom of=sparse bs=4k count=1 seek=256 status=none
	fallocate -p -o 1048576 -l 4096 sparse
	[ "$(stat -c %s sparse)" = 1052672 ] || fail punch
	cp --reflink=never big big3
	[ "$(sha256sum < big3)" = "$sum" ] || fail server-side copy
	;;
esac

cd /
echo "ok $vers"
