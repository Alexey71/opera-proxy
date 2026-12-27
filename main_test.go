package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Alexey71/opera-proxy/handler"
	clog "github.com/Alexey71/opera-proxy/log"
)

func TestLoadProxyBypassList(t *testing.T) {
	dir := t.TempDir()
	filename := filepath.Join(dir, "proxy-bypass.txt")
	content := "" +
		"# comment only\n" +
		"api2.sec-tunnel.com\n" +
		"*.example.com, https://download.test.local/list.txt\n" +
		"api2.sec-tunnel.com # duplicate\n" +
		"\n"
	if err := os.WriteFile(filename, []byte(content), 0o644); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}

	got, err := loadProxyBypassList(filename)
	if err != nil {
		t.Fatalf("loadProxyBypassList() error = %v", err)
	}

	want := []string{
		"api2.sec-tunnel.com",
		"*.example.com",
		"https://download.test.local/list.txt",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("loadProxyBypassList() = %#v, want %#v", got, want)
	}
}

func TestValidateAuth(t *testing.T) {
	tests := []struct {
		name     string
		user     string
		password string
		wantErr  bool
	}{
		{name: "both empty disables auth"},
		{name: "both set enables auth", user: "alice", password: "s3cret"},
		{name: "username only", user: "alice", wantErr: true},
		{name: "password only", password: "s3cret", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateAuth(tt.user, tt.password)
			if (err != nil) != tt.wantErr {
				t.Fatalf("validateAuth(%q, %q) error = %v, wantErr %v", tt.user, tt.password, err, tt.wantErr)
			}
		})
	}
}

func TestValidateTLS(t *testing.T) {
	tests := []struct {
		name      string
		socksMode bool
		certFile  string
		keyFile   string
		wantErr   bool
	}{
		{name: "no TLS in HTTP mode"},
		{name: "no TLS in SOCKS mode", socksMode: true},
		{name: "cert and key in HTTP mode", certFile: "server.crt", keyFile: "server.key"},
		{name: "cert only", certFile: "server.crt", wantErr: true},
		{name: "key only", keyFile: "server.key", wantErr: true},
		{name: "TLS in SOCKS mode", socksMode: true, certFile: "server.crt", keyFile: "server.key", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateTLS(tt.socksMode, tt.certFile, tt.keyFile)
			if (err != nil) != tt.wantErr {
				t.Fatalf("validateTLS(%v, %q, %q) error = %v, wantErr %v", tt.socksMode, tt.certFile, tt.keyFile, err, tt.wantErr)
			}
		})
	}
}

func writeSelfSignedCert(t *testing.T) (certFile, keyFile string, certPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey() error = %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "opera-proxy-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("x509.CreateCertificate() error = %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("x509.MarshalECPrivateKey() error = %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	dir := t.TempDir()
	certFile = filepath.Join(dir, "server.crt")
	keyFile = filepath.Join(dir, "server.key")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatalf("os.WriteFile(cert) error = %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("os.WriteFile(key) error = %v", err)
	}
	return certFile, keyFile, certPEM
}

func TestLoadTLSConfig(t *testing.T) {
	certFile, keyFile, _ := writeSelfSignedCert(t)

	cfg, err := loadTLSConfig(certFile, keyFile)
	if err != nil {
		t.Fatalf("loadTLSConfig() error = %v", err)
	}
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("TLS MinVersion = %d, want %d", cfg.MinVersion, tls.VersionTLS12)
	}
	if len(cfg.Certificates) != 1 {
		t.Fatalf("len(TLS Certificates) = %d, want 1", len(cfg.Certificates))
	}

	t.Run("missing certificate file", func(t *testing.T) {
		if _, err := loadTLSConfig(filepath.Join(t.TempDir(), "missing.crt"), keyFile); err == nil {
			t.Fatal("loadTLSConfig() error = nil, want error for missing certificate")
		}
	})

	t.Run("invalid key file", func(t *testing.T) {
		badKey := filepath.Join(t.TempDir(), "bad.key")
		if err := os.WriteFile(badKey, []byte("not a key"), 0o600); err != nil {
			t.Fatalf("os.WriteFile() error = %v", err)
		}
		if _, err := loadTLSConfig(certFile, badKey); err == nil {
			t.Fatal("loadTLSConfig() error = nil, want error for invalid key")
		}
	})
}

type redirectDialer struct {
	target string
}

func (d redirectDialer) Dial(network, _ string) (net.Conn, error) {
	return (&net.Dialer{}).Dial(network, d.target)
}

func (d redirectDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, d.target)
}

func newTestProxyLogger() *clog.CondLogger {
	return clog.NewCondLogger(log.New(io.Discard, "", 0), clog.INFO)
}

func TestHTTPSProxyListenerRequiresBasicAuth(t *testing.T) {
	certFile, keyFile, certPEM := writeSelfSignedCert(t)
	tlsConfig, err := loadTLSConfig(certFile, keyFile)
	if err != nil {
		t.Fatalf("loadTLSConfig() error = %v", err)
	}

	type upstreamRequest struct {
		path               string
		proxyAuthorization string
	}
	seen := make(chan upstreamRequest, 2)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- upstreamRequest{
			path:               r.URL.Path,
			proxyAuthorization: r.Header.Get("Proxy-Authorization"),
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	upstreamAddr := strings.TrimPrefix(upstream.URL, "http://")
	h := handler.NewProxyHandler(redirectDialer{target: upstreamAddr}, newTestProxyLogger(), handler.WithAuth("alice", "s3cret"))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}
	srv := &http.Server{Handler: h, TLSConfig: tlsConfig}
	done := make(chan error, 1)
	go func() {
		done <- srv.ServeTLS(ln, "", "")
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		<-done
	})

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("AppendCertsFromPEM() = false, want true")
	}
	newClient := func(proxyURL *url.URL) *http.Client {
		return &http.Client{Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: roots},
		}}
	}

	proxyURL := &url.URL{
		Scheme: "https",
		User:   url.UserPassword("alice", "s3cret"),
		Host:   ln.Addr().String(),
	}
	resp, err := newClient(proxyURL).Get("http://example.test/hello")
	if err != nil {
		t.Fatalf("GET through HTTPS proxy with credentials error = %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("io.ReadAll() error = %v", err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("GET through HTTPS proxy = status %d body %q, want 200 and %q", resp.StatusCode, string(body), "ok")
	}
	got := <-seen
	if got.path != "/hello" {
		t.Fatalf("upstream path = %q, want %q", got.path, "/hello")
	}
	if got.proxyAuthorization != "" {
		t.Fatalf("upstream received Proxy-Authorization %q, want it stripped", got.proxyAuthorization)
	}

	noAuthClient := newClient(&url.URL{Scheme: "https", Host: ln.Addr().String()})
	resp, err = noAuthClient.Get("http://example.test/hello")
	if err != nil {
		t.Fatalf("GET through HTTPS proxy without credentials error = %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("GET through HTTPS proxy without credentials = status %d, want %d", resp.StatusCode, http.StatusProxyAuthRequired)
	}
}
