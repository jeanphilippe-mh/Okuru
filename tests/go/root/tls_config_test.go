package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

func newTestServerCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, roots
}

// Exercise the actual server configuration without relying on a network port.
// The classical case also verifies compatibility with clients lacking ML-KEM.
func TestServerTLSHybridAndClassicalNegotiation(t *testing.T) {
	cert, roots := newTestServerCertificate(t)

	for _, group := range []tls.CurveID{tls.X25519MLKEM768, tls.X25519} {
		t.Run(group.String(), func(t *testing.T) {
			serverConn, clientConn := net.Pipe()
			defer serverConn.Close()
			defer clientConn.Close()
			deadline := time.Now().Add(5 * time.Second)
			_ = serverConn.SetDeadline(deadline)
			_ = clientConn.SetDeadline(deadline)
			config := newServerTLSConfig()
			config.Certificates = []tls.Certificate{cert}
			server := tls.Server(serverConn, config)
			client := tls.Client(clientConn, &tls.Config{
				MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
				NextProtos: []string{"h2"}, ServerName: "localhost", RootCAs: roots,
				CurvePreferences: []tls.CurveID{group},
			})
			serverResult := make(chan error, 1)
			go func() { serverResult <- server.Handshake() }()
			if err := client.Handshake(); err != nil {
				t.Fatalf("client TLS handshake failed: %v", err)
			}
			if err := <-serverResult; err != nil {
				t.Fatalf("server TLS handshake failed: %v", err)
			}
			state := client.ConnectionState()
			if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != "h2" || state.CurveID != group {
				t.Fatalf("unexpected TLS negotiation: version=%x ALPN=%q group=%v", state.Version, state.NegotiatedProtocol, state.CurveID)
			}
		})
	}

	t.Run("reject TLS 1.2", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		defer serverConn.Close()
		defer clientConn.Close()
		deadline := time.Now().Add(5 * time.Second)
		_ = serverConn.SetDeadline(deadline)
		_ = clientConn.SetDeadline(deadline)
		config := newServerTLSConfig()
		config.Certificates = []tls.Certificate{cert}
		server := tls.Server(serverConn, config)
		client := tls.Client(clientConn, &tls.Config{
			MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
			ServerName: "localhost", RootCAs: roots,
		})
		serverResult := make(chan error, 1)
		go func() { serverResult <- server.Handshake() }()
		if err := client.Handshake(); err == nil {
			t.Fatal("TLS 1.2 client unexpectedly connected")
		}
		if err := <-serverResult; err == nil {
			t.Fatal("server unexpectedly accepted TLS 1.2")
		}
	})
}

func TestServerAcceptsOnlyHTTP2OverTLS(t *testing.T) {
	cert, roots := newTestServerCertificate(t)
	var handled atomic.Int32
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			handled.Add(1)
			w.WriteHeader(http.StatusNoContent)
		}),
		TLSConfig: newServerTLSConfig(),
	}
	server.TLSConfig.Certificates = []tls.Certificate{cert}
	if err := configureServerHTTP2(server, httpTimeouts{idle: time.Second, transferIdle: time.Second}); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	serverResult := make(chan error, 1)
	go func() { serverResult <- server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() {
		_ = server.Close()
		if err := <-serverResult; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Server exit: %v", err)
		}
	})

	clientConfig := &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS13}
	url := "https://" + address + "/"
	t.Run("accept negotiated h2", func(t *testing.T) {
		transport := &http2.Transport{TLSClientConfig: clientConfig.Clone()}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
		response, err := client.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.ProtoMajor != 2 || response.StatusCode != http.StatusNoContent {
			t.Fatalf("Expected HTTP/2 204, got %s %s", response.Proto, response.Status)
		}
	})

	for _, offer := range []struct {
		name     string
		protocol []string
	}{
		{name: "reject offered HTTP/1.1", protocol: []string{"http/1.1"}},
		{name: "reject HTTP/1.1 without ALPN"},
	} {
		t.Run(offer.name, func(t *testing.T) {
			// Go TLS may complete the handshake without a negotiated protocol.
			// An ordinary HTTP/1.1 request must still fail before the handler.
			var connected, negotiated atomic.Bool
			config := clientConfig.Clone()
			config.NextProtos = offer.protocol
			dialer := &tls.Dialer{Config: config}
			transport := &http.Transport{
				DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					conn, err := dialer.DialContext(ctx, network, addr)
					if err == nil {
						negotiated.Store(conn.(*tls.Conn).ConnectionState().NegotiatedProtocol != "")
						connected.Store(true)
					}
					return conn, err
				},
			}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			response, err := client.Get(url)
			if response != nil {
				response.Body.Close()
				t.Errorf("Received an HTTP/1.1 response: %s", response.Status)
			}
			if err == nil || negotiated.Load() || (len(offer.protocol) == 0 && !connected.Load()) {
				t.Fatalf("Expected HTTP/1.1 to be refused, got %v", err)
			}
		})
	}
	if count := handled.Load(); count != 1 {
		t.Fatalf("Expected only the HTTP/2 request to reach the handler, got %d requests", count)
	}
}
