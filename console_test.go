//go:build !linux || !arm64 || webbench

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The console contract uses a simulated Core and a loopback-only listener.
var browserTransport = func(_ *testing.T, core exchange) exchange { return core }
var transportName = "in-memory"

// Disposable certificates are scoped to this process and browser test.
func testConsole(t *testing.T, session *labSession) (string, *x509.CertPool, tls.Certificate, tls.Certificate, []byte) {
	t.Helper()
	var root *x509.Certificate
	var signer *ecdsa.PrivateKey
	roots := x509.NewCertPool()
	cert := func(id int64) tls.Certificate {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		now := time.Now()
		c := &x509.Certificate{SerialNumber: big.NewInt(id), Subject: pkix.Name{CommonName: "XT12 local test"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(10 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature}
		switch id {
		case 1:
			c.Subject.CommonName = "XT12 test CA"
			c.IsCA = true
			c.BasicConstraintsValid = true
			c.KeyUsage |= x509.KeyUsageCertSign
			root, signer = c, key
		case 2, 5:
			c.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		default:
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, e := x509.CreateCertificate(rand.Reader, c, root, &key.PublicKey, signer)
		if e != nil {
			t.Fatal(e)
		}
		leaf, e := x509.ParseCertificate(der)
		if e != nil {
			t.Fatal(e)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	}
	root = cert(1).Leaf
	roots.AddCert(root)
	server, admin, other := cert(2), cert(3), cert(4)
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	l := fixture(t)
	if err := l.apply("sync"); err != nil {
		t.Fatal(err)
	}
	core := func(_ context.Context, frame []byte) ([]byte, error) {
		q, b, err := parseFrame(frame)
		if err != nil {
			return nil, err
		}
		reply, err := l.consoleReply(q, b)
		if err == nil {
			var result Status
			p, e := l.stored("rules.json")
			if e != nil || json.Unmarshal(reply, &result) != nil || result.Revision != revision(p) {
				t.Error("disk mismatch")
			}
		}
		return reply, err
	}
	transport := exchange(core)
	if os.Getenv("XT12E_BROWSER_PIPE") == "1" && session == nil {
		transport = browserTransport(t, core)
	}
	if session != nil {
		if session.access == nil {
			if err := l.setAccess(false); err != nil {
				t.Fatal("initial read-only state")
			}
			session.access = l.setAccess
		}
		if session.core == nil {
			session.core = transport
		}
		t.Cleanup(func() {
			if session.close() != nil {
				t.Error("failed to revoke session access")
			}
		})
	}
	srv := consoleServer(listener.Addr().String(), server, roots, admin.Leaf.Raw, transport)
	if session != nil {
		if session.core != nil {
			transport = session.core
		}
		srv = panelServerPage(listener.Addr().String(), &tls.Config{
			MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{server},
			SessionTicketsDisabled: true,
		}, session.authorized, transport, labLogoutPage, func(inner http.Handler) http.Handler {
			return session.handler(listener.Addr().String(), inner)
		})
		pin := sha256.Sum256(server.Leaf.RawSubjectPublicKeyInfo)
		session.spki = base64.StdEncoding.EncodeToString(pin[:])
		badListener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		bad := &http.Server{Handler: http.NotFoundHandler(), TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert(5)}, SessionTicketsDisabled: true}}
		badDone := make(chan error, 1)
		go func() { badDone <- bad.ServeTLS(badListener, "", "") }()
		t.Cleanup(func() {
			_ = bad.Close()
			if err := <-badDone; err != http.ErrServerClosed {
				t.Error(err)
			}
		})
		session.badOrigin = "https://" + badListener.Addr().String()
	}
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(listener, "", "") }()
	t.Cleanup(func() {
		_ = srv.Close()
		if e := <-done; e != http.ErrServerClosed {
			t.Error(e)
		}
	})
	return "https://" + srv.Addr, roots, admin, other, root.Raw
}

func secretDirectory(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		account, err := user.Current()
		if err != nil || exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "icacls.exe"), dir, "/inheritance:r", "/grant:r", "*"+account.Uid+":(OI)(CI)F").Run() != nil {
			t.Fatal("private temporary directory")
		}
	}
	return dir
}

func TestBrowserContract(t *testing.T) {
	if os.Getenv("XT12E_BROWSER_PIPE") != "1" {
		t.Skip("requires a parent process. Run tools/check.py for the separate loopback contract")
	}
	if os.Getenv("XT12E_BROWSER_SESSION") == "1" {
		runBrowserSession(t)
		return
	}
	origin, _, admin, _, ca := testConsole(t, nil)
	dir := secretDirectory(t)
	key, err := x509.MarshalPKCS8PrivateKey(admin.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, block := range map[string]*pem.Block{"ca": {Type: "CERTIFICATE", Bytes: ca}, "cert": {Type: "CERTIFICATE", Bytes: admin.Leaf.Raw}, "key": {Type: "PRIVATE KEY", Bytes: key}} {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(block), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(map[string]string{"origin": origin, "dir": dir, "transport": transportName}); err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func TestConsoleTLS(t *testing.T) {
	origin, roots, admin, other, _ := testConsole(t, nil)
	client := func(certs ...tls.Certificate) *http.Client {
		return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: certs}}}
	}
	for _, bad := range []*http.Client{client(), client(other)} {
		if r, err := bad.Get(origin + "/"); err == nil {
			r.Body.Close()
			t.Fatal("unapproved client certificate")
		}
	}
	a := client(admin)
	do := func(r *http.Request, want int) Status {
		t.Helper()
		res, err := a.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != want || res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("X-Frame-Options") != "DENY" {
			t.Fatalf("HTTP %d, want %d", res.StatusCode, want)
		}
		var s Status
		if want == 200 && json.NewDecoder(res.Body).Decode(&s) != nil {
			t.Fatal("status")
		}
		return s
	}
	get := func() *http.Request {
		r, _ := http.NewRequest("GET", origin+"/user/"+stateName, nil)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Dest", "empty")
		return r
	}
	s := do(get(), 200)
	post := func() *http.Request {
		r, _ := http.NewRequest("POST", origin+"/xt12e.cgi", strings.NewReader(namedPolicy))
		r.Header = get().Header
		for k, v := range map[string]string{"Origin": origin, "Content-Type": "application/json", "If-Match": "\"" + s.Revision + "\"", "X-XT12E-Action": "save", "X-XT12E-Token": s.Token, "X-XT12E-Request": strings.Repeat("a", 32)} {
			r.Header.Set(k, v)
		}
		return r
	}
	for _, change := range []func(*http.Request){
		func(r *http.Request) { r.Host = "foreign.invalid" },
		func(r *http.Request) { r.Header.Del("Origin") },
		func(r *http.Request) { r.Header.Set("Origin", "https://foreign.invalid") },
		func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") },
		func(r *http.Request) { r.Header.Add("X-XT12E-Token", s.Token) },
		func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") },
		func(r *http.Request) { r.URL.RawQuery = "a=b" },
		func(r *http.Request) { r.Header.Set("X-XT12E-Action", "shell") },
		func(r *http.Request) { r.ContentLength = -1 },
	} {
		r := post()
		change(r)
		do(r, 403)
	}
	if do(get(), 200).Token != s.Token {
		t.Fatal("unauthorized mutation")
	}
	if r := do(post(), 200); !r.Verified || r.Revision == s.Revision {
		t.Fatal("save")
	}
	do(post(), 502)
}

func TestConsoleFrame(t *testing.T) {
	l := fixture(t)
	if e := l.apply("sync"); e != nil {
		t.Fatal(e)
	}
	q := l.message("save", namedPolicy)
	data := q.frame([]byte(namedPolicy))
	call, body, e := parseFrame(data)
	if call != q || e != nil || string(body) != namedPolicy {
		t.Fatal("frame")
	}
	for _, bad := range [][]byte{nil, []byte("XT12E1 status\n{}"), data[:len(data)-1], append(bytes.Clone(data), 10), bytes.Replace(data, []byte("save"), []byte("save;id"), 1)} {
		if _, _, err := parseFrame(bad); err == nil {
			t.Fatal("bad frame")
		}
	}
}
