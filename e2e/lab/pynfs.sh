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

# pynfs.sh SERVER:/EXPORT runs the pynfs 4.0 and 4.1 conformance suites
# against a server, from a Debian bookworm container (pynfs needs xdrlib,
# gone from Python 3.13):
#
#	docker run -d --name gonfs-pynfs --network gonfs-net debian:bookworm-slim sleep infinity
#	docker cp e2e/lab/pynfs.sh gonfs-pynfs:/
#	docker exec gonfs-pynfs sh /pynfs.sh gonfs-gosrv:/mem
#
# Expected failures on go-nfs: 4.0 LOCK24 (RFC 7530 16.10.5 wants
# BAD_SEQID, as knfsd answers) and 4.1 EID4 (pynfs predates RFC 8881's
# EXCHGID4_FLAG_SUPP_FENCE_OPS).
set -eu
target=$1
if [ ! -d /pynfs ]; then
	apt-get update -qq
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq git python3 python3-ply python3-gssapi python3-distutils python3-setuptools >/dev/null
	git clone -q git://git.linux-nfs.org/projects/bfields/pynfs.git /pynfs
	(cd /pynfs && python3 setup.py build >/dev/null)
fi
cd /pynfs/nfs4.0
python3 testserver.py --maketree "$target" all >/tmp/40.log 2>&1 || true
echo "4.0: $(grep -E '^Of those' /tmp/40.log)"
grep -E ': FAILURE' /tmp/40.log || true
cd /pynfs/nfs4.1
python3 testserver.py --maketree "$target" all >/tmp/41.log 2>&1 || true
echo "4.1: $(grep -E '^Of those' /tmp/41.log)"
grep -E ': FAILURE' /tmp/41.log || true
