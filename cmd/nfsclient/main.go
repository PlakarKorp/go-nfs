/*
 * Copyright (c) 2026 Gilles Chehade <gilles@poolp.org>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

// Command nfsclient uses an NFS server through go-nfs: NFSv3 with MOUNT
// and NLM, or NFSv4.0 to 4.2, with AUTH_SYS or Kerberos.
//
//	nfsclient [flags] host:/export command [args]
//
// Commands:
//
//	ls PATH                 list a directory
//	stat PATH               show attributes
//	cat PATH                print a file
//	get REMOTE LOCAL        copy a file from the server
//	put LOCAL REMOTE        copy a file to the server
//	mkdir PATH              create directories
//	rm PATH                 remove a file or an empty directory
//	rmr PATH                remove a tree
//	mv OLD NEW              rename
//	ln OLD NEW              hard link
//	symlink TARGET PATH     symbolic link
//	readlink PATH           show a link's target
//	chmod MODE PATH         change the mode, octal
//	truncate SIZE PATH      change the size
//	df                      show the file system's space
//	lock PATH               take, test and release a byte-range lock
//	xattr ls|get|set|rm PATH [NAME [VALUE]]   extended attributes (4.2)
//	exports                 list the exports (MOUNT, any version)
//	rpcinfo                 list the registered programs (port mapper)
//	selftest [DIR]          exercise every feature in DIR, "." by default
//
// -tls protects the NFS connection with RPC-with-TLS (RFC 9289), with
// the client certificate of -cert and -key for mutual TLS, trusting the
// servers -cacert signed, or the system's roots.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"

	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/config"
	"github.com/go-krb5/krb5/keytab"

	"github.com/PlakarKorp/go-nfs/mount"
	"github.com/PlakarKorp/go-nfs/nfs3"
	"github.com/PlakarKorp/go-nfs/rpc"
	"github.com/PlakarKorp/go-nfs/rpc/gss"
	"github.com/PlakarKorp/go-nfs/rpcbind"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

type options struct {
	vers                 string
	port, mport, rpcbind int
	udp                  bool
	sec                  string
	keytab, principal    string
	krb5conf             string
	tls                  bool
	cert, key, cacert    string
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("nfsclient", flag.ContinueOnError)
	fl.SetOutput(stderr)
	var o options
	fl.StringVar(&o.vers, "vers", "4", "protocol: 2, 3, 4 (the highest minor), 4.0, 4.1 or 4.2")
	fl.IntVar(&o.port, "port", 0, "NFS port, 2049 or from the port mapper when 0")
	fl.IntVar(&o.mport, "mountport", 0, "MOUNT port (v2, v3), from the port mapper when 0")
	fl.IntVar(&o.rpcbind, "rpcbind", 111, "port mapper port")
	fl.BoolVar(&o.udp, "udp", false, "NFSv3 over UDP")
	fl.StringVar(&o.sec, "sec", "sys", "security: sys, krb5, krb5i or krb5p")
	fl.StringVar(&o.keytab, "keytab", "", "keytab of the Kerberos principal")
	fl.StringVar(&o.principal, "principal", "", "Kerberos principal, user@REALM")
	fl.StringVar(&o.krb5conf, "krb5conf", "/etc/krb5.conf", "Kerberos configuration")
	fl.BoolVar(&o.tls, "tls", false, "RPC-with-TLS for the NFS connection")
	fl.StringVar(&o.cert, "cert", "", "PEM client certificate, for mutual TLS")
	fl.StringVar(&o.key, "key", "", "PEM key of -cert")
	fl.StringVar(&o.cacert, "cacert", "", "PEM CA the server certificate is checked against")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if fl.NArg() < 2 {
		fmt.Fprintln(stderr, "usage: nfsclient [flags] host:/export command [args]")
		fl.PrintDefaults()
		return 2
	}
	host, export, ok := strings.Cut(fl.Arg(0), ":")
	if !ok || !strings.HasPrefix(export, "/") {
		fmt.Fprintf(stderr, "nfsclient: %q is not host:/export\n", fl.Arg(0))
		return 2
	}
	cmd, cargs := fl.Arg(1), fl.Args()[2:]
	var err error
	switch cmd {
	case "exports":
		err = exports(ctx, stdout, host, &o)
	case "rpcinfo":
		err = rpcinfo(ctx, stdout, host, &o)
	default:
		var c *conn
		if c, err = connect(ctx, host, export, &o); err != nil {
			break
		}
		err = c.do(ctx, stdout, cmd, cargs)
		if cerr := c.close(ctx); err == nil {
			err = cerr
		}
	}
	if errors.Is(err, errUsage) {
		fmt.Fprintf(stderr, "nfsclient: %s: %v\n", cmd, err)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "nfsclient: %v\n", err)
		return 1
	}
	return 0
}

var errUsage = errors.New("bad arguments")

// auth returns the RPC authentication of the options.
func auth(host string, prog, vers uint32, o *options) (rpc.ClientAuth, error) {
	prot := map[string]rpc.RpcGssServiceT{"krb5": rpc.RpcGssSvcNone, "krb5i": rpc.RpcGssSvcIntegrity, "krb5p": rpc.RpcGssSvcPrivacy}
	if o.sec == "sys" {
		return nil, nil
	}
	p, ok := prot[o.sec]
	if !ok {
		return nil, fmt.Errorf("security %q: %w", o.sec, errUsage)
	}
	user, realm, ok := strings.Cut(o.principal, "@")
	if !ok || o.keytab == "" {
		return nil, fmt.Errorf("kerberos needs -principal user@REALM and -keytab: %w", errUsage)
	}
	cfg, err := config.Load(o.krb5conf)
	if err != nil {
		return nil, fmt.Errorf("krb5 configuration: %w", err)
	}
	kt, err := keytab.Load(o.keytab)
	if err != nil {
		return nil, fmt.Errorf("keytab: %w", err)
	}
	cl := client.NewWithKeytab(user, realm, kt, cfg, client.DisablePAFXFAST(true))
	if err := cl.Login(); err != nil {
		return nil, fmt.Errorf("kerberos login: %w", err)
	}
	return gss.NewClientAuth(gss.ClientConfig{Krb5: cl, Service: "nfs/" + host, Protection: p, Prog: prog, Vers: vers})
}

// tlsConfig returns the RPC-with-TLS configuration of the options, nil
// without -tls.
func tlsConfig(o *options) (*tls.Config, error) {
	if !o.tls {
		if o.cert != "" || o.key != "" || o.cacert != "" {
			return nil, fmt.Errorf("-cert, -key and -cacert need -tls: %w", errUsage)
		}
		return nil, nil
	}
	cfg := &tls.Config{}
	if o.cert != "" || o.key != "" {
		pair, err := tls.LoadX509KeyPair(o.cert, o.key)
		if err != nil {
			return nil, fmt.Errorf("client certificate: %w", err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	if o.cacert != "" {
		b, err := os.ReadFile(o.cacert)
		if err != nil {
			return nil, fmt.Errorf("CA: %w", err)
		}
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(b) {
			return nil, fmt.Errorf("CA %s: no certificate", o.cacert)
		}
	}
	return cfg, nil
}

func exports(ctx context.Context, w io.Writer, host string, o *options) error {
	network := "tcp"
	if o.udp {
		network = "udp"
	}
	port := o.mport
	if port == 0 {
		pm, err := rpc.Dial(ctx, network, net.JoinHostPort(host, strconv.Itoa(o.rpcbind)), nil)
		if err != nil {
			return err
		}
		p, err := (&rpcbind.Client{C: pm}).GetPort(ctx, mount.MOUNT_PROGRAM, mount.MOUNT_V3, proto(network))
		_ = pm.Close() // only the answer matters
		if err != nil {
			return err
		}
		port = int(p)
	}
	c, err := rpc.Dial(ctx, network, net.JoinHostPort(host, strconv.Itoa(port)), &rpc.DialOptions{Auth: nfs3.DefaultAuth()})
	if err != nil {
		return err
	}
	defer c.Close()
	ex, err := (&mount.Client{RPC: c}).Exports(ctx)
	if err != nil {
		return err
	}
	for _, e := range ex {
		groups := strings.Join(e.Groups, ",")
		if groups == "" {
			groups = "*"
		}
		fmt.Fprintf(w, "%s\t%s\n", e.Dir, groups)
	}
	return nil
}

func proto(network string) uint32 {
	if network == "udp" {
		return rpcbind.IPPROTO_UDP
	}
	return rpcbind.IPPROTO_TCP
}

func rpcinfo(ctx context.Context, w io.Writer, host string, o *options) error {
	c, err := rpc.Dial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(o.rpcbind)), nil)
	if err != nil {
		return err
	}
	defer c.Close()
	ms, err := (&rpcbind.Client{C: c}).Dump(ctx)
	if err != nil {
		return err
	}
	names := map[uint32]string{100000: "portmapper", 100003: "nfs", 100005: "mountd", 100021: "nlockmgr", 100024: "status"}
	for _, m := range ms {
		p := "tcp"
		if m.Prot == rpcbind.IPPROTO_UDP {
			p = "udp"
		}
		fmt.Fprintf(w, "%d\t%d\t%s\t%d\t%s\n", m.Prog, m.Vers, p, m.Port, names[m.Prog])
	}
	return nil
}

// parseMode parses an octal mode.
func parseMode(s string) (fs.FileMode, error) {
	m, err := strconv.ParseUint(s, 8, 32)
	if err != nil || m > 0o7777 {
		return 0, fmt.Errorf("mode %q: %w", s, errUsage)
	}
	return fs.FileMode(m&0o777) | unixBits(m), nil
}

func unixBits(m uint64) fs.FileMode {
	var f fs.FileMode
	if m&0o4000 != 0 {
		f |= fs.ModeSetuid
	}
	if m&0o2000 != 0 {
		f |= fs.ModeSetgid
	}
	if m&0o1000 != 0 {
		f |= fs.ModeSticky
	}
	return f
}
