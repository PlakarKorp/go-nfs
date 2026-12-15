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

# kmatrix.sh SERVER mounts /data and /mem of SERVER with the kernel client
# over NFSv3 (TCP and UDP) and 4.0 to 4.2 and runs workload.sh on each.
s=$1
mkdir -p /mnt/t
for exp in /data /mem; do
for o in vers=3,proto=tcp vers=3,proto=udp vers=4.0 vers=4.1 vers=4.2; do
	if ! out=$(mount -t nfs -o $o,timeo=50,retrans=2 $s:$exp /mnt/t 2>&1); then
		echo "$exp $o: MOUNT FAILED: $out"; continue
	fi
	r=$(timeout 300 sh "$(dirname "$0")/workload.sh" /mnt/t 2>&1 | tail -2 | tr '\n' ' ')
	echo "$exp $o: $r"
	umount /mnt/t || umount -f -l /mnt/t
done
done
