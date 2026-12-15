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
set -e
case "$1" in
knfsd)
	mkdir -p /export
	mount -t tmpfs tmpfs /export
	chmod 1777 /export
	echo "/export *(rw,sync,no_subtree_check,no_root_squash,insecure,fsid=0)" > /etc/exports
	mount -t nfsd nfsd /proc/fs/nfsd 2>/dev/null || true
	rpcbind -w
	rpc.statd --no-notify -p 32765 -o 32766
	exportfs -ra
	rpc.nfsd --udp -V 3 -V 4 -V 4.1 -V 4.2 8 || rpc.nfsd -V 3 -V 4 -V 4.1 -V 4.2 8
	rpc.mountd -p 32767 -F &
	echo READY
	exec sleep infinity
	;;
ganesha)
	# FSAL_VFS needs file handles, which neither overlayfs nor tmpfs
	# gives: run with a volume on /export.
	mkdir -p /export /var/run/ganesha
	chmod 1777 /export
	cat > /etc/ganesha/ganesha.conf <<EOC
NFS_CORE_PARAM { Protocols = 3, 4; NLM_Port = 32768; MNT_Port = 32767; Rquota_Port = 32769; }
NFSV4 { Minor_Versions = 0, 1, 2; Graceless = true; }
EXPORT {
	Export_Id = 1; Path = /export; Pseudo = /export;
	Access_Type = RW; Squash = No_Root_Squash; SecType = sys;
	Protocols = 3, 4; Transports = TCP, UDP;
	FSAL { Name = VFS; }
}
LOG { Default_Log_Level = WARN; }
EOC
	rpcbind -w
	rpc.statd --no-notify -p 32765 -o 32766 || true
	echo READY
	exec ganesha.nfsd -F -L /dev/stdout -f /etc/ganesha/ganesha.conf
	;;
client)
	rpcbind -w || true
	rpc.statd --no-notify || true
	echo READY
	exec sleep infinity
	;;
*)
	exec "$@"
	;;
esac
