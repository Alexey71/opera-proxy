package handler

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Alexey71/opera-proxy/dialer"
	"github.com/things-go/go-socks5/statute"
)

type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

func (f dialFunc) Dial(network, address string) (net.Conn, error) {
	return f(context.Background(), network, address)
}

func (f dialFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

func basicAuthHeader(username, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
}

func TestParseProxyBasicAuth(t *testing.T) {
	tests := []struct {
		name       string
		header     string
		wantUser   string
		wantPass   string
		wantParsed bool
	}{
		{
			name:       "valid credentials",
			header:     basicAuthHeader("alice", "s3cret"),
			wantUser:   "alice",
			wantPass:   "s3cret",
			wantParsed: true,
		},
		{
			name:       "case-insensitive scheme",
			header:     "basic " + base64.StdEncoding.EncodeToString([]byte("alice:s3cret")),
			wantUser:   "alice",
			wantPass:   "s3cret",
			wantParsed: true,
		},
		{
			name:       "colon in password",
			header:     basicAuthHeader("alice", "pa:ss"),
			wantUser:   "alice",
			wantPass:   "pa:ss",
			wantParsed: true,
		},
		{name: "empty header", header: ""},
		{name: "wrong scheme", header: "Bearer token"},
		{name: "invalid base64", header: "Basic !!!"},
		{name: "missing colon", header: "Basic " + base64.StdEncoding.EncodeToString([]byte("alice"))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user, pass, ok := parseProxyBasicAuth(tt.header)
			if ok != tt.wantParsed || user != tt.wantUser || pass != tt.wantPass {
				t.Fatalf("parseProxyBasicAuth(%q) = (%q, %q, %v), want (%q, %q, %v)",
					tt.header, user, pass, ok, tt.wantUser, tt.wantPass, tt.wantParsed)
			}
		})
	}
}

func TestProxyHandlerRequiresBasicAuth(t *testing.T) {
	tests := []struct {
		name   string
		header string
	}{
		{name: "missing header"},
		{name: "wrong password", header: basicAuthHeader("alice", "wrong")},
		{name: "wrong username", header: basicAuthHeader("bob", "s3cret")},
		{name: "wrong scheme", header: "Bearer s3cret"},
		{name: "malformed header", header: "Basic !!!"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proxied := &recordingDialer{name: "proxied"}
			h := NewProxyHandler(proxied, testProxyLogger(), WithAuth("alice", "s3cret"))
			req := httptest.NewRequest(http.MethodGet, "http://example.com/path", nil)
			if tt.header != "" {
				req.Header.Set("Proxy-Authorization", tt.header)
			}
			rr := httptest.NewRecorder()

			h.ServeHTTP(rr, req)

			if rr.Code != http.StatusProxyAuthRequired {
				t.Fatalf("ServeHTTP() status = %d, want %d", rr.Code, http.StatusProxyAuthRequired)
			}
			if got, want := rr.Header().Get("Proxy-Authenticate"), `Basic realm="opera-proxy"`; got != want {
				t.Fatalf("Proxy-Authenticate = %q, want %q", got, want)
			}
			if len(proxied.addresses) != 0 {
				t.Fatalf("dialer must not be called on failed authentication, got %#v", proxied.addresses)
			}
		})
	}
}

func TestProxyHandlerAllowsValidBasicAuthAndStripsHeader(t *testing.T) {
	type upstreamRequest struct {
		proxyAuthorization string
		path               string
	}
	seen := make(chan upstreamRequest, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- upstreamRequest{
			proxyAuthorization: r.Header.Get("Proxy-Authorization"),
			path:               r.URL.Path,
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	upstreamAddr := strings.TrimPrefix(upstream.URL, "http://")
	baseDialer := &net.Dialer{}
	proxyDialer := dialFunc(func(ctx context.Context, network, _ string) (net.Conn, error) {
		return baseDialer.DialContext(ctx, network, upstreamAddr)
	})
	h := NewProxyHandler(proxyDialer, testProxyLogger(), WithAuth("alice", "pa:ss"))

	req := httptest.NewRequest(http.MethodGet, "http://example.com/hello", nil)
	req.Header.Set("Proxy-Authorization", basicAuthHeader("alice", "pa:ss"))
	rr := httptest.NewRecorder()

	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("ServeHTTP() status = %d, want %d", rr.Code, http.StatusOK)
	}
	if body := rr.Body.String(); body != "ok" {
		t.Fatalf("ServeHTTP() body = %q, want %q", body, "ok")
	}
	got := <-seen
	if got.path != "/hello" {
		t.Fatalf("upstream path = %q, want %q", got.path, "/hello")
	}
	if got.proxyAuthorization != "" {
		t.Fatalf("upstream received Proxy-Authorization %q, want it stripped", got.proxyAuthorization)
	}
}

func TestProxyHandlerAuthDisabledStripsProxyAuthorization(t *testing.T) {
	seen := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Get("Proxy-Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	upstreamAddr := strings.TrimPrefix(upstream.URL, "http://")
	baseDialer := &net.Dialer{}
	proxyDialer := dialFunc(func(ctx context.Context, network, _ string) (net.Conn, error) {
		return baseDialer.DialContext(ctx, network, upstreamAddr)
	})
	h := NewProxyHandler(proxyDialer, testProxyLogger())

	req := httptest.NewRequest(http.MethodGet, "http://example.com/hello", nil)
	req.Header.Set("Proxy-Authorization", basicAuthHeader("alice", "s3cret"))
	rr := httptest.NewRecorder()

	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("ServeHTTP() status = %d, want %d", rr.Code, http.StatusOK)
	}
	if got := <-seen; got != "" {
		t.Fatalf("upstream received Proxy-Authorization %q, want it stripped", got)
	}
}

func TestProxyHandlerRequiresAuthForConnect(t *testing.T) {
	newConnectRequest := func(header string) *http.Request {
		req := &http.Request{
			Method:     http.MethodConnect,
			URL:        &url.URL{Host: "secure.example.com:443"},
			Host:       "secure.example.com:443",
			RequestURI: "secure.example.com:443",
			Proto:      "HTTP/1.1",
			ProtoMajor: 1,
			ProtoMinor: 1,
			Header:     make(http.Header),
		}
		if header != "" {
			req.Header.Set("Proxy-Authorization", header)
		}
		return req
	}

	t.Run("missing credentials", func(t *testing.T) {
		proxied := &recordingDialer{name: "proxied"}
		h := NewProxyHandler(proxied, testProxyLogger(), WithAuth("alice", "s3cret"))
		rr := httptest.NewRecorder()

		h.ServeHTTP(rr, newConnectRequest(""))

		if rr.Code != http.StatusProxyAuthRequired {
			t.Fatalf("ServeHTTP() status = %d, want %d", rr.Code, http.StatusProxyAuthRequired)
		}
		if len(proxied.addresses) != 0 {
			t.Fatalf("dialer must not be called on failed authentication, got %#v", proxied.addresses)
		}
	})

	t.Run("valid credentials", func(t *testing.T) {
		proxied := &recordingDialer{name: "proxied"}
		h := NewProxyHandler(proxied, testProxyLogger(), WithAuth("alice", "s3cret"))
		rr := httptest.NewRecorder()

		h.ServeHTTP(rr, newConnectRequest(basicAuthHeader("alice", "s3cret")))

		if rr.Code != http.StatusBadGateway {
			t.Fatalf("ServeHTTP() status = %d, want %d", rr.Code, http.StatusBadGateway)
		}
		if len(proxied.addresses) != 1 || proxied.addresses[0] != "secure.example.com:443" {
			t.Fatalf("dialer addresses = %#v, want []string{\"secure.example.com:443\"}", proxied.addresses)
		}
	})
}

func TestProxyHandlerAuthDisabledForEmptyCredentials(t *testing.T) {
	proxied := &recordingDialer{name: "proxied"}
	h := NewProxyHandler(proxied, testProxyLogger(), WithAuth("", ""))
	req := httptest.NewRequest(http.MethodGet, "http://example.com/path", nil)
	rr := httptest.NewRecorder()

	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("ServeHTTP() status = %d, want %d", rr.Code, http.StatusInternalServerError)
	}
	if len(proxied.addresses) != 1 || proxied.addresses[0] != "example.com:80" {
		t.Fatalf("dialer addresses = %#v, want []string{\"example.com:80\"}", proxied.addresses)
	}
}

type channelDialer struct {
	calls chan string
}

func (d *channelDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

func (d *channelDialer) DialContext(_ context.Context, _, address string) (net.Conn, error) {
	d.calls <- address
	return nil, errors.New("upstream failed")
}

func startSocksTestServer(t *testing.T, upstream dialer.ContextDialer, auth ClientCredentials) net.Conn {
	t.Helper()
	srv, err := NewSocksServer(upstream, log.New(io.Discard, "", 0), auth)
	if err != nil {
		t.Fatalf("NewSocksServer() error = %v", err)
	}
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.ServeConn(server)
	}()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Errorf("SOCKS server goroutine did not exit")
		}
	})
	if err := client.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetDeadline() error = %v", err)
	}
	return client
}

func writeBytes(t *testing.T, conn net.Conn, data []byte) {
	t.Helper()
	if _, err := conn.Write(data); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
}

func readBytes(t *testing.T, conn net.Conn, n int) []byte {
	t.Helper()
	buf := make([]byte, n)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("ReadFull() error = %v", err)
	}
	return buf
}

func socksUserPassPacket(username, password string) []byte {
	packet := []byte{statute.UserPassAuthVersion, byte(len(username))}
	packet = append(packet, username...)
	packet = append(packet, byte(len(password)))
	packet = append(packet, password...)
	return packet
}

var socksConnectRequest = []byte{
	statute.VersionSocks5, statute.CommandConnect, 0x00,
	statute.ATYPIPv4, 127, 0, 0, 1, 0, 80,
}

func TestSocksServerRejectsClientsWithoutCredentials(t *testing.T) {
	upstream := &channelDialer{calls: make(chan string, 1)}
	conn := startSocksTestServer(t, upstream, ClientCredentials{Username: "alice", Password: "s3cret"})

	// Only offer "no authentication"; an authenticated server must reject it.
	writeBytes(t, conn, []byte{statute.VersionSocks5, 1, statute.MethodNoAuth})
	got := readBytes(t, conn, 2)
	want := []byte{statute.VersionSocks5, statute.MethodNoAcceptable}
	if string(got) != string(want) {
		t.Fatalf("method selection = %v, want %v", got, want)
	}
	select {
	case address := <-upstream.calls:
		t.Fatalf("upstream dialer called with %q, want no call", address)
	default:
	}
}

func TestSocksServerRejectsWrongPassword(t *testing.T) {
	upstream := &channelDialer{calls: make(chan string, 1)}
	conn := startSocksTestServer(t, upstream, ClientCredentials{Username: "alice", Password: "s3cret"})

	writeBytes(t, conn, []byte{statute.VersionSocks5, 1, statute.MethodUserPassAuth})
	got := readBytes(t, conn, 2)
	if want := []byte{statute.VersionSocks5, statute.MethodUserPassAuth}; string(got) != string(want) {
		t.Fatalf("method selection = %v, want %v", got, want)
	}

	writeBytes(t, conn, socksUserPassPacket("alice", "wrong"))
	got = readBytes(t, conn, 2)
	if want := []byte{statute.UserPassAuthVersion, statute.AuthFailure}; string(got) != string(want) {
		t.Fatalf("auth result = %v, want %v", got, want)
	}
	select {
	case address := <-upstream.calls:
		t.Fatalf("upstream dialer called with %q, want no call", address)
	default:
	}
}

func TestSocksServerRejectsWrongUsername(t *testing.T) {
	upstream := &channelDialer{calls: make(chan string, 1)}
	conn := startSocksTestServer(t, upstream, ClientCredentials{Username: "alice", Password: "s3cret"})

	writeBytes(t, conn, []byte{statute.VersionSocks5, 1, statute.MethodUserPassAuth})
	got := readBytes(t, conn, 2)
	if want := []byte{statute.VersionSocks5, statute.MethodUserPassAuth}; string(got) != string(want) {
		t.Fatalf("method selection = %v, want %v", got, want)
	}

	writeBytes(t, conn, socksUserPassPacket("bob", "s3cret"))
	got = readBytes(t, conn, 2)
	if want := []byte{statute.UserPassAuthVersion, statute.AuthFailure}; string(got) != string(want) {
		t.Fatalf("auth result = %v, want %v", got, want)
	}
	select {
	case address := <-upstream.calls:
		t.Fatalf("upstream dialer called with %q, want no call", address)
	default:
	}
}

func TestSocksServerAuthenticatesAndConnects(t *testing.T) {
	upstream := &channelDialer{calls: make(chan string, 1)}
	conn := startSocksTestServer(t, upstream, ClientCredentials{Username: "alice", Password: "s3cret"})

	writeBytes(t, conn, []byte{statute.VersionSocks5, 1, statute.MethodUserPassAuth})
	got := readBytes(t, conn, 2)
	if want := []byte{statute.VersionSocks5, statute.MethodUserPassAuth}; string(got) != string(want) {
		t.Fatalf("method selection = %v, want %v", got, want)
	}

	writeBytes(t, conn, socksUserPassPacket("alice", "s3cret"))
	got = readBytes(t, conn, 2)
	if want := []byte{statute.UserPassAuthVersion, statute.AuthSuccess}; string(got) != string(want) {
		t.Fatalf("auth result = %v, want %v", got, want)
	}

	writeBytes(t, conn, socksConnectRequest)
	select {
	case address := <-upstream.calls:
		if address != "127.0.0.1:80" {
			t.Fatalf("upstream dial address = %q, want %q", address, "127.0.0.1:80")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream dialer was not called after successful authentication")
	}
	reply := readBytes(t, conn, 10)
	if reply[0] != statute.VersionSocks5 {
		t.Fatalf("connect reply version = %d, want %d", reply[0], statute.VersionSocks5)
	}
	if reply[1] == statute.RepSuccess {
		t.Fatalf("connect reply = %v, want a failure reply after upstream dial error", reply[:2])
	}
}

func TestSocksServerWithoutAuthKeepsNoAuthBehavior(t *testing.T) {
	upstream := &channelDialer{calls: make(chan string, 1)}
	conn := startSocksTestServer(t, upstream, ClientCredentials{})

	writeBytes(t, conn, []byte{statute.VersionSocks5, 1, statute.MethodNoAuth})
	got := readBytes(t, conn, 2)
	if want := []byte{statute.VersionSocks5, statute.MethodNoAuth}; string(got) != string(want) {
		t.Fatalf("method selection = %v, want %v", got, want)
	}

	writeBytes(t, conn, socksConnectRequest)
	select {
	case address := <-upstream.calls:
		if address != "127.0.0.1:80" {
			t.Fatalf("upstream dial address = %q, want %q", address, "127.0.0.1:80")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream dialer was not called")
	}
}
