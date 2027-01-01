//go:build !linux || !arm64 || webbench

package main

// Desktop-only HTTPS adapter. No listener or TLS stack is linked into Core.
import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"time"
)

type exchange func(context.Context, []byte) ([]byte, error)

func desktopConsole(host, user, dir string) error {
	addr, e := netip.ParseAddr(host)
	if e != nil || !addr.Is4() || !addr.IsPrivate() || !regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,31}$`).MatchString(user) {
		return errors.New("console_target")
	}
	ssh, e := exec.LookPath("ssh")
	if e != nil || !filepath.IsAbs(ssh) {
		return errors.New("console_ssh")
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return errors.New("console_directory")
	}
	for _, p := range []string{"identity", "known_hosts", "server.pem", "server.key", "admin.pem", "admin-ca.pem"} {
		info, err := os.Lstat(filepath.Join(dir, p))
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > 65536 ||
			runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
			return errors.New("console_files")
		}
	}
	server, e := tls.LoadX509KeyPair(filepath.Join(dir, "server.pem"), filepath.Join(dir, "server.key"))
	if e != nil || server.Leaf == nil || server.Leaf.IsCA || server.Leaf.VerifyHostname("127.0.0.1") != nil ||
		time.Now().Before(server.Leaf.NotBefore) || time.Now().After(server.Leaf.NotAfter) {
		return errors.New("console_identity")
	}
	roots := x509.NewCertPool()
	ca, e := readLimit(filepath.Join(dir, "admin-ca.pem"), 65536)
	if e != nil || !roots.AppendCertsFromPEM(ca) {
		return errors.New("console_ca")
	}
	data, e := readLimit(filepath.Join(dir, "admin.pem"), 65536)
	block, rest := pem.Decode(data)
	if e != nil || block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("console_admin")
	}
	admin, e := x509.ParseCertificate(block.Bytes)
	if e != nil || admin.IsCA {
		return errors.New("console_admin")
	}
	if _, err := admin.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return errors.New("console_admin")
	}
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return errors.New("console_bind")
	}
	defer listener.Close()
	transfer := sshTransfer(ssh, dir, host, user, "22")
	srv := consoleServer(listener.Addr().String(), server, roots, admin.Raw, transfer)
	fmt.Println("XT12 Enhanced https://" + srv.Addr + "/")
	time.AfterFunc(min(15*time.Minute, time.Until(admin.NotAfter), time.Until(server.Leaf.NotAfter)), func() { _ = srv.Close() })
	if err := srv.ServeTLS(listener, "", ""); !errors.Is(err, http.ErrServerClosed) {
		return errors.New("console_tls")
	}
	return nil
}

func sshTransfer(ssh, dir, host, user, port string) exchange {
	return func(ctx context.Context, frame []byte) ([]byte, error) {
		cmd := exec.CommandContext(ctx, ssh, "-F", "none", "-p", port, "-T", "-4", "-a", "-x", "-o", "BatchMode=yes", "-o", "PreferredAuthentications=publickey", "-o", "IdentitiesOnly=yes",
			"-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=known_hosts",
			"-o", "GlobalKnownHostsFile=none", "-o", "UpdateHostKeys=no", "-o", "ConnectTimeout=5", "-o", "ClearAllForwardings=yes",
			"-i", "identity", "-l", user, host, program+" console-lab")
		cmd.Dir = dir
		cmd.WaitDelay = time.Second
		cmd.Stdin = bytes.NewReader(frame)
		var out commandOutput
		cmd.Stdout = &out
		if cmd.Run() != nil {
			return nil, errors.New("console_transport")
		}
		return out.data.Bytes(), nil
	}
}

func consoleServer(host string, server tls.Certificate, roots *x509.CertPool, admin []byte, transfer exchange) *http.Server {
	config := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{server},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, SessionTicketsDisabled: true,
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 || !bytes.Equal(s.PeerCertificates[0].Raw, admin) {
				return errors.New("console_admin")
			}
			return nil
		}}
	return panelServer(host, config, func(r *http.Request) bool {
		return len(r.TLS.VerifiedChains) != 0
	}, transfer)
}

// Kept out of router packages. Reuse this handler in tests of a separate
// local TLS service. Its identity must be checked again after a slow body.
func panelServer(host string, config *tls.Config, authorize func(*http.Request) bool, transfer exchange) *http.Server {
	return panelServerPage(host, config, authorize, transfer, nil, nil)
}

func headerOne(r *http.Request, key string) string {
	v := r.Header.Values(key)
	if len(v) != 1 {
		return ""
	}
	return v[0]
}

func panelBoundary(host string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		peer, e := netip.ParseAddrPort(r.RemoteAddr)
		if e != nil || !peer.Addr().IsLoopback() || r.TLS == nil || r.Host != host ||
			r.RequestURI != r.URL.Path || len(r.TransferEncoding) != 0 || len(r.Header.Values("Content-Encoding")) != 0 || len(r.Trailer) != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func panelServerPage(host string, config *tls.Config, authorize func(*http.Request) bool, transfer exchange, decorate func([]byte) []byte, wrap func(http.Handler) http.Handler) *http.Server {
	// Serialize panel requests without queuing a backlog of stale writes.
	active := make(chan struct{}, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		deny := func() { w.WriteHeader(http.StatusForbidden) }
		if !authorize(r) {
			deny()
			return
		}
		one := func(key string) string { return headerOne(r, key) }
		var e error
		site := one("Sec-Fetch-Site")
		if r.Method == "GET" && r.ContentLength == 0 && r.URL.Path == "/" && (site == "none" || site == "same-origin") && one("Sec-Fetch-Mode") == "navigate" {
			var nonce [16]byte
			if _, err := rand.Read(nonce[:]); err != nil {
				deny()
				return
			}
			token := hex.EncodeToString(nonce[:])
			h.Set("Content-Type", "text/html; charset=utf-8")
			h.Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; connect-src 'self'; style-src 'nonce-"+token+"'; script-src 'nonce-"+token+"'")
			page := managedPage()
			if decorate != nil {
				page = decorate(page)
			}
			for _, tag := range []string{"script", "style"} {
				page = bytes.ReplaceAll(page, []byte("<"+tag+">"), []byte("<"+tag+" nonce=\""+token+"\">"))
			}
			_, _ = w.Write(page)
			return
		}
		if site != "same-origin" || one("Sec-Fetch-Dest") != "empty" {
			deny()
			return
		}
		var q webCall
		var body []byte
		switch {
		case r.Method == "GET" && r.URL.Path == "/user/"+stateName && r.ContentLength == 0:
			q.action = "status"
		case r.Method == "POST" && r.URL.Path == "/xt12e.cgi" && one("Origin") == "https://"+host && one("Content-Type") == "application/json":
			q, e = parseCall(one("X-XT12E-Action"), one("X-XT12E-Token"), one("If-Match"), one("X-XT12E-Request"), strconv.FormatInt(r.ContentLength, 10))
			if e != nil {
				deny()
				return
			}
			// Server.ReadTimeout bounds the whole request. No reader outlives ServeHTTP.
			body, e = io.ReadAll(io.LimitReader(r.Body, int64(q.length)+1))
			if e != nil || len(body) != q.length {
				deny()
				return
			}
		default:
			deny()
			return
		}
		select {
		case active <- struct{}{}:
			defer func() { <-active }()
		default:
			w.WriteHeader(http.StatusConflict)
			return
		}
		if !authorize(r) {
			deny()
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		data, e := transfer(ctx, q.frame(body))
		// An admitted operation may have committed. Withhold the receipt
		// after logout and require a fresh read before another attempt.
		if !authorize(r) {
			deny()
			return
		}
		var s Status
		if e != nil || len(data) > 65536 || json.Unmarshal(data, &s) != nil || s.Owner != "xt12e-v1" || s.Version != version || q.action != "status" && s.Receipt != q.request {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		h.Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	})
	var final http.Handler = handler
	if wrap != nil {
		final = wrap(final)
	}
	return &http.Server{Addr: host, TLSConfig: config, Handler: panelBoundary(host, final), ReadHeaderTimeout: 4 * time.Second, ReadTimeout: 8 * time.Second,
		WriteTimeout: 40 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0)}
}
