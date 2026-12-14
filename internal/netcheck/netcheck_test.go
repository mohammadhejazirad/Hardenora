package netcheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"
)

func TestDialRejectsUntrustedCertificate(t *testing.T) {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", mustConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_ = c.Close()
		}
	}()
	_, err = Dial(context.Background(), Options{Address: ln.Addr().String(), ServerName: "127.0.0.1", Timeout: time.Second})
	if err == nil {
		t.Fatal("untrusted certificate was accepted")
	}
}

func TestDialAcceptsPinnedRoot(t *testing.T) {
	cert, roots := testCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 1)
				_, _ = c.Read(buf)
			}(c)
		}
	}()
	res, err := Dial(context.Background(), Options{
		Address: ln.Addr().String(), ServerName: "127.0.0.1", Roots: roots, Timeout: 2 * time.Second,
	})
	if err != nil || !res.OK || res.Peer == "" {
		t.Fatalf("%+v %v", res, err)
	}
}

func mustConfig(t *testing.T) *tls.Config {
	t.Helper()
	cert, _ := testCert(t)
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
}

func testCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	certPEM, keyPEM := generate(t)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return cert, pool
}
