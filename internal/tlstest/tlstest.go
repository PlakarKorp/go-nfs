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

// Package tlstest makes the certificates of RPC-with-TLS tests: a
// certificate authority, a server and a client certificate it signed.
package tlstest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// PKI is a certificate authority with a server certificate, for
// localhost, 127.0.0.1 and ::1, and a client certificate.
type PKI struct {
	Pool           *x509.CertPool
	Server, Client tls.Certificate
	// The same in PEM.
	CAPEM, ServerPEM, ServerKeyPEM, ClientPEM, ClientKeyPEM []byte
}

// New makes a PKI.
func New(t testing.TB) *PKI {
	t.Helper()
	caKey, caPEM, ca := issue(t, &x509.Certificate{
		Subject:               pkix.Name{CommonName: "go-nfs test CA"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}, nil, nil)
	p := &PKI{Pool: x509.NewCertPool(), CAPEM: caPEM}
	p.Pool.AddCert(ca)
	var key *ecdsa.PrivateKey
	key, p.ServerPEM, _ = issue(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "localhost"},
		DNSNames:    []string{"localhost"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, ca, caKey)
	p.Server, p.ServerKeyPEM = pair(t, p.ServerPEM, key)
	key, p.ClientPEM, _ = issue(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "client"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, ca, caKey)
	p.Client, p.ClientKeyPEM = pair(t, p.ClientPEM, key)
	return p
}

// issue signs tmpl with parent's key, or self-signs it when parent is
// nil.
func issue(t testing.TB, tmpl, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*ecdsa.PrivateKey, []byte, *x509.Certificate) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	Check(t, err)
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().Add(24 * time.Hour)
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	Check(t, err)
	cert, err := x509.ParseCertificate(der)
	Check(t, err)
	return key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), cert
}

func pair(t testing.TB, certPEM []byte, key *ecdsa.PrivateKey) (tls.Certificate, []byte) {
	der, err := x509.MarshalECPrivateKey(key)
	Check(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	Check(t, err)
	return c, keyPEM
}

// Check fails the test on err.
func Check(t testing.TB, err error) {
	if err != nil {
		t.Helper()
		t.Fatal(err)
	}
}

// ServerConfig returns the server's configuration, verifying the client
// certificates the CA signed as auth says.
func (p *PKI) ServerConfig(auth tls.ClientAuthType) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{p.Server}, ClientCAs: p.Pool, ClientAuth: auth}
}

// ClientConfig returns a client's configuration trusting the CA, with
// the client certificate when cert is true.
func (p *PKI) ClientConfig(cert bool) *tls.Config {
	c := &tls.Config{RootCAs: p.Pool}
	if cert {
		c.Certificates = []tls.Certificate{p.Client}
	}
	return c
}

// Files are the PEM files WriteFiles writes.
type Files struct {
	CA, Cert, Key, ClientCert, ClientKey string
}

// WriteFiles writes the PKI in PEM files under dir.
func (p *PKI) WriteFiles(t testing.TB, dir string) Files {
	t.Helper()
	f := Files{
		CA:         filepath.Join(dir, "ca.pem"),
		Cert:       filepath.Join(dir, "server.pem"),
		Key:        filepath.Join(dir, "server.key"),
		ClientCert: filepath.Join(dir, "client.pem"),
		ClientKey:  filepath.Join(dir, "client.key"),
	}
	for path, b := range map[string][]byte{f.CA: p.CAPEM, f.Cert: p.ServerPEM, f.Key: p.ServerKeyPEM, f.ClientCert: p.ClientPEM, f.ClientKey: p.ClientKeyPEM} {
		Check(t, os.WriteFile(path, b, 0o600))
	}
	return f
}
