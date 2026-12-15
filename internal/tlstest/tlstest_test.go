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

package tlstest_test

import (
	"crypto/tls"
	"errors"
	"net"
	"os"
	"testing"

	"github.com/PlakarKorp/go-nfs/internal/tlstest"
)

// fatalTB records Fatal instead of stopping the test.
type fatalTB struct {
	testing.TB
	failed bool
}

func (f *fatalTB) Helper()      {}
func (f *fatalTB) Fatal(...any) { f.failed = true }

func TestCheck(t *testing.T) {
	for _, tt := range []struct {
		err  error
		fail bool
	}{{nil, false}, {errors.New("x"), true}} {
		f := &fatalTB{TB: t}
		tlstest.Check(f, tt.err)
		if f.failed != tt.fail {
			t.Fatalf("Check(%v) failed=%v", tt.err, f.failed)
		}
	}
}

func TestHandshake(t *testing.T) {
	p := tlstest.New(t)
	files := p.WriteFiles(t, t.TempDir())
	if _, err := tls.LoadX509KeyPair(files.ClientCert, files.ClientKey); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(files.CA); err != nil || string(b) != string(p.CAPEM) {
		t.Fatalf("ca file: %v", err)
	}
	a, b := net.Pipe()
	srv := tls.Server(a, p.ServerConfig(tls.RequireAndVerifyClientCert))
	cfg := p.ClientConfig(true)
	cfg.ServerName = "127.0.0.1"
	cli := tls.Client(b, cfg)
	errc := make(chan error, 1)
	go func() { errc <- srv.Handshake() }()
	if err := cli.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if st := srv.ConnectionState(); len(st.VerifiedChains) == 0 || st.PeerCertificates[0].Subject.CommonName != "client" {
		t.Fatalf("client not verified: %+v", st.PeerCertificates)
	}
	if len(p.ClientConfig(false).Certificates) != 0 {
		t.Fatal("client config without a certificate has one")
	}
	_ = a.Close()
	_ = b.Close()
}
