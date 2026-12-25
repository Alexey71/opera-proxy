package handler

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strings"
)

const proxyAuthRealm = "opera-proxy"

// ClientCredentials holds the optional username and password required from
// clients connecting to the local proxy listener.
type ClientCredentials struct {
	Username string
	Password string
}

// Enabled reports whether client authentication is configured.
func (c ClientCredentials) Enabled() bool {
	return c.Username != "" || c.Password != ""
}

// valid reports whether the supplied credentials match the configured ones.
// Both values are hashed first so the comparison takes constant time
// regardless of the input lengths.
func (c ClientCredentials) valid(username, password string) bool {
	wantUser := sha256.Sum256([]byte(c.Username))
	gotUser := sha256.Sum256([]byte(username))
	wantPass := sha256.Sum256([]byte(c.Password))
	gotPass := sha256.Sum256([]byte(password))
	return subtle.ConstantTimeCompare(wantUser[:], gotUser[:])&
		subtle.ConstantTimeCompare(wantPass[:], gotPass[:]) == 1
}

// Valid implements socks5.CredentialStore for SOCKS5 username/password
// authentication (RFC 1929).
func (c ClientCredentials) Valid(username, password, _ string) bool {
	return c.valid(username, password)
}

// parseProxyBasicAuth parses a Proxy-Authorization header using the Basic
// authentication scheme as defined in RFC 7617.
func parseProxyBasicAuth(header string) (username, password string, ok bool) {
	scheme, encoded, found := strings.Cut(strings.TrimSpace(header), " ")
	if !found || !strings.EqualFold(scheme, "Basic") {
		return "", "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return "", "", false
	}
	username, password, ok = strings.Cut(string(decoded), ":")
	if !ok {
		return "", "", false
	}
	return username, password, true
}

// requireProxyAuth checks the Proxy-Authorization header when client
// authentication is enabled. On failure it writes a 407 response and returns
// false; the caller must not forward the request.
func (s *ProxyHandler) requireProxyAuth(wr http.ResponseWriter, req *http.Request) bool {
	if !s.credentials.Enabled() {
		return true
	}
	username, password, ok := parseProxyBasicAuth(req.Header.Get("Proxy-Authorization"))
	if !ok || !s.credentials.valid(username, password) {
		s.logger.Warning("Proxy authentication failed: %v", req.RemoteAddr)
		wr.Header().Set("Proxy-Authenticate", `Basic realm="`+proxyAuthRealm+`"`)
		http.Error(wr, "Proxy Authentication Required", http.StatusProxyAuthRequired)
		return false
	}
	return true
}
