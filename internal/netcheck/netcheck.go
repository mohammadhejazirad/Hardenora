package netcheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"time"
)

// Result is the only information kept from an opt-in TLS dial.
// Host inventory is not sent.
type Result struct {
	OK      bool   `json:"ok"`
	Peer    string `json:"peer,omitempty"`
	Expires string `json:"expires,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// Options configures one TLS handshake. Roots nil uses the system pool.
// InsecureSkipVerify is not available.
type Options struct {
	Address    string
	ServerName string
	Roots      *x509.CertPool
	Timeout    time.Duration
}

// Dial performs a verified TLS handshake and closes the connection.
func Dial(ctx context.Context, opt Options) (Result, error) {
	if opt.Address == "" {
		return Result{}, errors.New("network check address is empty")
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, opt.Timeout)
	defer cancel()
	d := tls.Dialer{
		NetDialer: &net.Dialer{},
		Config: &tls.Config{
			ServerName: opt.ServerName,
			RootCAs:    opt.Roots,
			MinVersion: tls.VersionTLS12,
		},
	}
	conn, err := d.DialContext(ctx, "tcp", opt.Address)
	if err != nil {
		return Result{Detail: "tls handshake failed"}, err
	}
	defer conn.Close()
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return Result{}, errors.New("connection is not TLS")
	}
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return Result{}, errors.New("peer presented no certificate")
	}
	peer := state.PeerCertificates[0]
	return Result{
		OK:      true,
		Peer:    peer.Subject.String(),
		Expires: peer.NotAfter.UTC().Format(time.RFC3339),
	}, nil
}

// Format is a single English line for text output.
func Format(r Result, err error) string {
	if err != nil {
		if r.Detail != "" {
			return r.Detail
		}
		return fmt.Sprintf("tls handshake failed: %v", err)
	}
	return "ok"
}
