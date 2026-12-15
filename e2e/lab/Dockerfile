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

# The end-to-end lab: the Linux kernel NFS server and client, NFS-Ganesha,
# and an MIT Kerberos KDC, in one image run with different commands.
FROM debian:trixie-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
	nfs-kernel-server nfs-common rpcbind \
	nfs-ganesha nfs-ganesha-vfs \
	krb5-kdc krb5-admin-server krb5-user \
	procps iproute2 attr acl python3 \
	&& rm -rf /var/lib/apt/lists/*
COPY *.sh /lab/
RUN chmod +x /lab/*.sh
ENTRYPOINT ["/lab/run.sh"]
