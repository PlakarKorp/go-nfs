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

// Command nfsserver serves directories, or memory file systems, over
// NFSv2, NFSv3, NFSv4.0 to 4.2, MOUNT, NLM and NSM.
//
//	nfsserver [flags] /name=dir[,option...] ...
//
// dir is a directory, or "mem" for a file system in memory. Options:
//
//	ro                    read-only
//	squash=root|all|none  identity squashing, root by default
//	anon=uid:gid          the anonymous identity, 65534:65534 by default
//	sec=sys:krb5:krb5i:krb5p:none  accepted flavors, sys by default
//	clients=cidr+cidr     allowed client networks, all by default
//	secure                require a reserved source port
//	xprtsec=none:tls:mtls accepted transport security, all by default
//	refer=host[:port]:/path+...  an NFSv4 referral to other servers
//	ds=host:port+...      pNFS data servers striping the export's files
//	stripe=N              bytes per data server in turn, 1 MiB by default
//
// -tlscert and -tlskey enable RPC-with-TLS (RFC 9289); -tlsclientca
// verifies the client certificates xprtsec=mtls requires. -ds serves
// as a pNFS data server, which must export the same file systems in the
// same order as its metadata server.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/go-krb5/krb5/keytab"

	"github.com/PlakarKorp/go-nfs/export"
	"github.com/PlakarKorp/go-nfs/server"
	"github.com/PlakarKorp/go-nfs/vfs/memfs"
	"github.com/PlakarKorp/go-nfs/vfs/osfs"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stderr, nil))
}

// run serves until ctx ends; ready, if set, receives the server once
// it listens.
func run(ctx context.Context, args []string, stderr io.Writer, ready func(*server.Server)) int {
	fl := flag.NewFlagSet("nfsserver", flag.ContinueOnError)
	fl.SetOutput(stderr)
	var cfg server.Config
	fl.StringVar(&cfg.Addr, "listen", ":2049", "address of the NFS programs")
	fl.StringVar(&cfg.PortmapAddr, "portmap", ":111", "address of the port mapper, \"\" for none")
	fl.BoolVar(&cfg.UDP, "udp", false, "also serve over UDP")
	ktPath := fl.String("keytab", "", "keytab enabling RPCSEC_GSS")
	fl.DurationVar(&cfg.Grace, "grace", 0, "grace period after start")
	fl.DurationVar(&cfg.Lease, "lease", 0, "NFSv4 lease, 90s when 0")
	fl.BoolVar(&cfg.DataServer, "ds", false, "serve as a pNFS data server")
	fl.StringVar(&cfg.StateDir, "state", "", "directory keeping the NSM state across restarts")
	tlsCert := fl.String("tlscert", "", "PEM certificate enabling RPC-with-TLS")
	tlsKey := fl.String("tlskey", "", "PEM key of -tlscert")
	clientCA := fl.String("tlsclientca", "", "PEM CA verifying client certificates")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if fl.NArg() == 0 {
		fmt.Fprintln(stderr, "nfsserver: no export")
		fl.Usage()
		return 2
	}
	cfg.Exports = &export.Table{}
	for _, spec := range fl.Args() {
		e, err := parseExport(spec)
		if err == nil {
			err = cfg.Exports.Add(e)
		}
		if err != nil {
			fmt.Fprintf(stderr, "nfsserver: %s: %v\n", spec, err)
			return 2
		}
	}
	if *ktPath != "" {
		kt, err := keytab.Load(*ktPath)
		if err != nil {
			return exit(stderr, err)
		}
		cfg.Keytab = kt
	}
	tc, err := loadTLS(*tlsCert, *tlsKey, *clientCA)
	if err != nil {
		return exit(stderr, err)
	}
	cfg.TLS = tc
	cfg.OnError = func(err error) { fmt.Fprintf(stderr, "nfsserver: %v\n", err) }
	srv, err := server.Start(cfg)
	if err != nil {
		return exit(stderr, err)
	}
	fmt.Fprintf(stderr, "nfsserver: serving on %s\n", srv.Addr())
	if ready != nil {
		ready(srv)
	}
	<-ctx.Done()
	return exit(stderr, srv.Close())
}

// exit reports err, if any, and returns the exit status.
func exit(stderr io.Writer, err error) int {
	if err == nil {
		return 0
	}
	fmt.Fprintf(stderr, "nfsserver: %v\n", err)
	return 1
}

// loadTLS returns the configuration of RPC-with-TLS, nil without a
// certificate.
func loadTLS(cert, key, clientCA string) (*tls.Config, error) {
	if cert == "" && key == "" && clientCA == "" {
		return nil, nil
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, fmt.Errorf("tls: %w", err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}}
	if clientCA != "" {
		b, err := os.ReadFile(clientCA)
		if err != nil {
			return nil, fmt.Errorf("tls client CA: %w", err)
		}
		cfg.ClientCAs = x509.NewCertPool()
		if !cfg.ClientCAs.AppendCertsFromPEM(b) {
			return nil, fmt.Errorf("tls client CA %s: no certificate", clientCA)
		}
		cfg.ClientAuth = tls.VerifyClientCertIfGiven
	}
	return cfg, nil
}

var xprtsecs = map[string]export.Xprtsec{"none": export.XprtsecNone, "tls": export.XprtsecTLS, "mtls": export.XprtsecMTLS}

var flavors = map[string]export.Flavor{
	"none": export.FlavorNone, "sys": export.FlavorSys,
	"krb5": export.FlavorKrb5, "krb5i": export.FlavorKrb5i, "krb5p": export.FlavorKrb5p,
}

func parseExport(spec string) (*export.Export, error) {
	path, rest, ok := strings.Cut(spec, "=")
	if !ok || !strings.HasPrefix(path, "/") {
		return nil, errors.New("want /name=dir[,option...]")
	}
	opts := strings.Split(rest, ",")
	e := &export.Export{Path: path}
	if opts[0] == "mem" {
		e.FS = memfs.New(uint32(os.Getuid()), uint32(os.Getgid()))
	} else {
		fs, err := osfs.New(opts[0], nil)
		if err != nil {
			return nil, err
		}
		e.FS = fs
	}
	for _, o := range opts[1:] {
		k, v, _ := strings.Cut(o, "=")
		switch k {
		case "ro":
			e.ReadOnly = true
		case "secure":
			e.Secure = true
		case "squash":
			sq, ok := map[string]export.Squash{"root": export.SquashRoot, "all": export.SquashAll, "none": export.SquashNone}[v]
			if !ok {
				return nil, fmt.Errorf("squash %q", v)
			}
			e.Squash = sq
		case "anon":
			u, g, _ := strings.Cut(v, ":")
			uid, err1 := strconv.ParseUint(u, 10, 32)
			gid, err2 := strconv.ParseUint(g, 10, 32)
			if err := errors.Join(err1, err2); err != nil {
				return nil, fmt.Errorf("anon %q: %w", v, err)
			}
			e.AnonUID, e.AnonGID, e.AnonSet = uint32(uid), uint32(gid), true
		case "sec":
			for _, f := range strings.Split(v, ":") {
				fl, ok := flavors[f]
				if !ok {
					return nil, fmt.Errorf("sec %q", f)
				}
				e.Flavors = append(e.Flavors, fl)
			}
		case "xprtsec":
			for _, x := range strings.Split(v, ":") {
				m, ok := xprtsecs[x]
				if !ok {
					return nil, fmt.Errorf("xprtsec %q", x)
				}
				e.Xprtsec = append(e.Xprtsec, m)
			}
		case "clients":
			for _, c := range strings.Split(v, "+") {
				p, err := netip.ParsePrefix(c)
				if err != nil {
					a, aerr := netip.ParseAddr(c)
					if aerr != nil {
						return nil, fmt.Errorf("clients: %w", err)
					}
					p = netip.PrefixFrom(a, a.BitLen())
				}
				e.Clients = append(e.Clients, p)
			}
		case "refer":
			for _, r := range strings.Split(v, "+") {
				i := strings.Index(r, ":/") // the host may carry a port
				if i <= 0 {
					return nil, fmt.Errorf("refer %q: want host[:port]:/path", r)
				}
				e.Refer = append(e.Refer, export.Location{Server: r[:i], Path: r[i+1:]})
			}
		case "ds":
			e.DataServers = strings.Split(v, "+")
		case "stripe":
			n, err := strconv.ParseUint(v, 10, 32)
			if err != nil {
				return nil, fmt.Errorf("stripe %q: %w", v, err)
			}
			e.StripeUnit = uint32(n)
		default:
			return nil, fmt.Errorf("unknown option %q", o)
		}
	}
	return e, nil
}
