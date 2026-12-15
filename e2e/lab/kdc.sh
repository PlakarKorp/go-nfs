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

# kdc.sh host...: an MIT KDC for realm GONFS.TEST. Each host gets the
# principals nfs/<host> and host/<host> in $KEYTABS/<host>.keytab; user
# alice (password alice) gets $KEYTABS/alice.keytab. The clients' krb5.conf
# is written to $KEYTABS/krb5.conf, the KDC being reached as $KDC_HOST.
set -e
REALM=GONFS.TEST
KEYTABS=${KEYTABS:-/keytabs}
KDC_HOST=${KDC_HOST:-$(hostname -f)}

cat > /etc/krb5.conf <<EOF
[libdefaults]
	default_realm = $REALM
	dns_lookup_kdc = false
	dns_lookup_realm = false
	rdns = false
[realms]
	$REALM = {
		kdc = $KDC_HOST
		admin_server = $KDC_HOST
	}
[domain_realm]
	.gonfs.test = $REALM
	gonfs.test = $REALM
EOF

mkdir -p /etc/krb5kdc /var/lib/krb5kdc "$KEYTABS"
cat > /etc/krb5kdc/kdc.conf <<EOF
[kdcdefaults]
	kdc_ports = 88
	kdc_tcp_ports = 88
[realms]
	$REALM = {
		database_name = /var/lib/krb5kdc/principal
		key_stash_file = /etc/krb5kdc/stash
		supported_enctypes = aes256-cts-hmac-sha1-96:normal aes128-cts-hmac-sha1-96:normal aes256-cts-hmac-sha384-192:normal aes128-cts-hmac-sha256-128:normal
	}
EOF

kdb5_util create -s -r "$REALM" -P "kdc master key"
kadmin.local -q "addprinc -pw alice alice"
rm -f "$KEYTABS"/*.keytab
kadmin.local -q "ktadd -k $KEYTABS/alice.keytab -norandkey alice"
for h in "$@"; do
	kadmin.local -q "addprinc -randkey nfs/$h"
	kadmin.local -q "addprinc -randkey host/$h"
	kadmin.local -q "ktadd -k $KEYTABS/$h.keytab nfs/$h host/$h"
done
cp /etc/krb5.conf "$KEYTABS/krb5.conf"
chmod 644 "$KEYTABS"/*
echo READY
exec krb5kdc -n
