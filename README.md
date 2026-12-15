# go-nfs

An NFS client and server library in Go: ONC RPC, rpcbind, MOUNT, NFSv2,
NFSv3, NFSv4.0, 4.1 and 4.2, NLM and NSM, with AUTH_SYS, RPCSEC_GSS
Kerberos and RPC-with-TLS.

## Packages

| Package | What |
|---|---|
| `xdr`, `cmd/xdrgen` | XDR encoding and the generator of the protocol types from `.x` files |
| `rpc` | ONC RPC client and server over TCP and UDP, record marking, reply cache, AUTH_NONE and AUTH_SYS, RPC-with-TLS (RFC 9289) |
| `rpc/gss` | RPCSEC_GSS krb5, krb5i and krb5p, client and server (RFC 2203, RFC 4121 on go-krb5) |
| `rpcbind` | port mapper v2, v3 and v4: client and registry |
| `mount` | MOUNT v1 and v3: client and server |
| `nfs2` | NFSv2: client (`FS`, `File`, io/fs) and server |
| `nfs3` | NFSv3: client (`FS`, `File`, io/fs) and server |
| `nfs4` | NFSv4.0, 4.1 and 4.2: client (`FS`, `File`, io/fs) and server |
| `nlm`, `nsm` | NLM v1, v3 and v4 locks and shares with GRANTED callbacks; the status monitor |
| `locks` | the lock table NLM and NFSv4 share, so v3 and v4 clients see each other's locks |
| `export` | the export table: read-only, secure ports, squashing, anonymous identity, flavors, transport security, client prefixes, referrals, pNFS data servers |
| `vfs`, `vfs/memfs`, `vfs/osfs` | the handle-based file system servers export, with permission and NFSv4 ACL checks; in memory, and on the host (Linux, macOS) |
| `server` | every program on one port, with the port mapper, as a ready server |
| `cmd/nfsserver` | a server: `nfsserver /data=/srv/data,squash=none /mem=mem` |
| `cmd/nfsclient` | a client: `nfsclient host:/export ls /`, `selftest` exercises every feature |

## NFSv4

- **4.0:** client ids, seqid-ordered opens and locks, RENEW, delegations
  recalled over the callback channel.
- **4.1:** sessions with slots and the backchannel, EXCHANGE_ID, RECLAIM_COMPLETE,
  SECINFO_NO_NAME, directory delegations with notifications of added,
  removed and renamed entries; the client caches the directories it
  holds. pNFS with the files layout (RFC 8881 13): an export's
  `DataServers` stripe each file over other servers, run with
  `DataServer` set, that serve the same file system; the client reads
  and writes on them, falling back to the metadata server when they fail.
  `nfsserver -ds` runs a data server, `ds=h1:2049+h2:2049` points an
  export at them.
- **4.2:** extended attributes, ALLOCATE and DEALLOCATE, SEEK, READ_PLUS,
  COPY and CLONE.
- **Both sides:** grace and reclaim after a server restart, an `IDMapper`
  for `name@domain` owners, ACLs, named attributes and referrals.

The client picks the highest minor version the server serves. It
re-establishes lost state and keeps up to `Concurrency` READs or WRITEs
in flight.

## Testing

`go test -race ./...` runs the unit and protocol tests. Every package has
tests in its external test package, and most are at 100% statement
coverage. The client suites also run against a remote server:
`NFS4_TEST_REMOTE=host:port/export`, `NFS3_TEST_REMOTE`,
`MOUNT_TEST_REMOTE` and `RPCBIND_TEST_REMOTE`.

`e2e/lab` builds one Debian image for the knfsd, NFS-Ganesha, kernel client
and KDC containers:

- `kmatrix.sh` mounts `nfsserver` with the Linux kernel client over v3 TCP,
  v3 UDP, 4.0, 4.1 and 4.2, on a memory and a disk export, and runs
  `workload.sh`: data, attributes, links, renames, NLM and v4 locks,
  xattrs, fallocate, hole punching and copy_file_range.
- `pynfs.sh` runs the pynfs 4.0 and 4.1 suites. Every test passes except
  one in each, LOCK24 and EID4: pynfs predates RFC 7530 16.10.5 and
  RFC 8881 there.
- `nfsclient selftest` passes against `nfsserver`, knfsd and NFS-Ganesha,
  over AUTH_SYS, krb5, krb5i and krb5p, for each version each server serves.
- The kernel client also mounts `nfsserver` over RPC-with-TLS (`xprtsec=tls`
  and `mtls`), sets and enforces ACLs with `nfs4_setfacl`, follows its
  referrals, and stripes its I/O over two `nfsserver -ds` with the files
  layout. pynfs passes its referral tests.

Known server bug: knfsd on Linux 7.2 sends replies with bad integrity
checksums to parallel krb5i READs. The kernel client gets EIO as well.

## Other Go implementations

| | go-nfs | willscott/go-nfs | vmware go-nfs-client | buildbarn | tailscale/nfsv4 | dittofs |
|---|---|---|---|---|---|---|
| Library | client and server | server | client | internal | server | internal |
| NFSv2 | yes | - | - | - | - | - |
| NFSv3, MOUNT | yes | yes | client | - | - | yes |
| NFSv4.0 / 4.1 / 4.2 | all | 4.0 | - | 4.0, 4.1 | 4.1, 4.2 read-only | all |
| NLM, NSM | yes | - | - | - | - | yes |
| UDP | yes | - | - | - | - | v3 |
| Kerberos | krb5, krb5i, krb5p | - | - | - | - | released versions |
| 4.2 data operations | yes | - | - | - | - | yes |
| RPC-with-TLS | yes | - | - | - | - | yes |
| NFSv4 ACLs | yes | - | - | unverified | - | yes |
| Named attributes | yes | - | - | yes | - | - |
| Referrals | yes | - | - | unverified | - | unverified |
| Directory delegations | yes | - | - | - | yes | unverified |
| pNFS files layout | yes | - | - | - | - | - |

Not implemented: pNFS block and flexfiles layouts.

NFSv4 ACLs (RFC 8881 6) are enforced by `vfs`, so NFSv3 honours them
too, and named attributes (RFC 8881 5.3) are served, for file systems
that store them: `vfs/memfs` does, `vfs/osfs` does not, as Linux file
systems have POSIX ACLs only and no attribute streams. An export can be
a referral to another server (`export.Export.Refer`, knfsd's `refer=`),
which the client follows.
