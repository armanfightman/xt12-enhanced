//go:build !linux || !arm64 || webbench

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Test-only local login, independent of Merlin and never linked into ARM64 Core.
// The one-use secret is sent over the parent/child pipe, never in the URL.
type labSession struct {
	mu         sync.RWMutex
	flight     sync.RWMutex
	secret     [32]byte
	id         string
	loginUntil time.Time
	until      time.Time
	attempts   int
	revoked    atomic.Bool
	core       exchange
	access     func(bool) error
	spki       string
	badOrigin  string
}

func newSession(t *testing.T) *labSession {
	s := &labSession{loginUntil: time.Now().Add(time.Minute), attempts: 5}
	if _, err := rand.Read(s.secret[:]); err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *labSession) authorized(r *http.Request) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cs := r.CookiesNamed("__Host-lab")
	return len(cs) == 1 && s.id != "" && !s.revoked.Load() && time.Now().Before(s.until) &&
		subtle.ConstantTimeCompare([]byte(cs[0].Value), []byte(s.id)) == 1
}

func (s *labSession) setAccess(write bool) error {
	if s.access == nil {
		return nil
	}
	return s.access(write)
}

func (s *labSession) close() error {
	s.flight.Lock()
	defer s.flight.Unlock()
	s.revoked.Store(true)
	return s.setAccess(false)
}

const labLoginPage = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in · XT12 Enhanced</title><style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#faf7f5;color:#262628;font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{width:min(100%,440px);background:#fff;border:1px solid #dfd3cd;border-radius:16px;padding:clamp(24px,6vw,40px);box-shadow:0 12px 40px #2626280d}
.brand{font-weight:750;letter-spacing:-.02em}.eyebrow{color:#a34e32;font-size:12px;font-weight:700;letter-spacing:.08em;text-transform:uppercase}
h1{font-size:clamp(24px,6vw,30px);line-height:1.2;margin:16px 0 8px}p{color:#6b625f}form{display:grid;gap:12px;margin-top:24px}label{font-weight:650}
input,button{font:inherit;min-height:46px;border-radius:8px}input{width:100%;border:1px solid #bbaaa3;padding:10px 12px}button{border:0;background:#a34e32;color:white;font-weight:700;padding:10px 18px;cursor:pointer}
:focus-visible{outline:3px solid #c87558;outline-offset:3px}#message{margin:0;color:#9a3024;min-height:1.5em}
</style></head><body><main><div class="brand">XT12 Enhanced</div><p class="eyebrow">Lab access</p><h1>Sign in to the panel</h1>
<p>Enter the single-use secret from the trusted channel.</p>
<form id="login"><label for="secret">Single-use secret</label><input id="secret" type="password" autocomplete="off" required maxlength="64">
<button type="submit">Sign in</button><p id="message" role="alert"></p></form></main><script>
document.getElementById('login').addEventListener('submit',async e=>{e.preventDefault();const input=document.getElementById('secret');
const secret=input.value;input.value='';try{const r=await fetch('/login',{method:'POST',headers:{'Content-Type':'application/json','X-XT12E-Login':'1'},body:JSON.stringify({secret})});
if(r.ok){location.replace('/')}else{document.getElementById('message').textContent='Sign-in failed'}}catch{document.getElementById('message').textContent='Sign-in failed'}});
</script></body></html>`

func labLogoutPage(page []byte) []byte {
	endHeader := bytes.Index(page, []byte("</header>"))
	if endHeader < 0 {
		return page
	}
	endActions := bytes.LastIndex(page[:endHeader], []byte("</div>"))
	if endActions < 0 {
		return page
	}
	button := `<button id="lab-logout" class="button compact" type="button">Sign out</button><span id="lab-logout-error" role="alert" hidden>Could not confirm revocation</span>`
	page = append(bytes.Clone(page[:endActions]), append([]byte(button), page[endActions:]...)...)
	script := `<script>
document.getElementById('lab-logout').addEventListener('click',async()=>{try{const r=await fetch('/logout',{method:'POST',headers:{'Content-Type':'application/json','X-XT12E-Logout':'1'},body:'{}'});if(r.ok){location.replace('/login');return}}catch{}document.getElementById('lab-logout-error').hidden=false});
</script>`
	return bytes.Replace(page, []byte("</body>"), []byte(script+"</body>"), 1)
}

func (s *labSession) handler(host string, inner http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		deny := func() { w.WriteHeader(http.StatusForbidden) }
		one := func(key string) string { return headerOne(r, key) }
		if r.URL.Path == "/login" && r.Method == "GET" && r.ContentLength == 0 &&
			(one("Sec-Fetch-Site") == "none" || one("Sec-Fetch-Site") == "same-origin") && one("Sec-Fetch-Mode") == "navigate" {
			var nonce [16]byte
			if _, err := rand.Read(nonce[:]); err != nil {
				deny()
				return
			}
			n := hex.EncodeToString(nonce[:])
			h.Set("Content-Type", "text/html; charset=utf-8")
			h.Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; connect-src 'self'; style-src 'nonce-"+n+"'; script-src 'nonce-"+n+"'")
			page := labLoginPage
			for _, tag := range []string{"style", "script"} {
				page = strings.Replace(page, "<"+tag+">", "<"+tag+` nonce="`+n+`">`, 1)
			}
			_, _ = io.WriteString(w, page)
			return
		}
		if r.URL.Path != "/login" && r.URL.Path != "/logout" {
			s.flight.RLock()
			defer s.flight.RUnlock()
			inner.ServeHTTP(w, r)
			return
		}
		if r.Method != "POST" || one("Origin") != "https://"+host || one("Sec-Fetch-Site") != "same-origin" ||
			one("Sec-Fetch-Dest") != "empty" || one("Content-Type") != "application/json" || r.ContentLength < 0 || r.ContentLength > 128 ||
			(r.URL.Path == "/login" && one("X-XT12E-Login") != "1") || (r.URL.Path == "/logout" && one("X-XT12E-Logout") != "1") {
			deny()
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 129))
		if err != nil || int64(len(body)) != r.ContentLength {
			deny()
			return
		}
		s.flight.Lock()
		defer s.flight.Unlock()
		if r.URL.Path == "/logout" {
			if string(body) != "{}" || !s.authorized(r) {
				deny()
				return
			}
			s.revoked.Store(true)
			http.SetCookie(w, &http.Cookie{Name: "__Host-lab", Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
			if s.setAccess(false) != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.revoked.Load() || s.attempts <= 0 || !time.Now().Before(s.loginUntil) {
			s.secret = [32]byte{}
			deny()
			return
		}
		s.attempts--
		const prefix = `{"secret":"`
		const suffix = `"}`
		var candidate [32]byte
		valid := len(body) == len(prefix)+64+len(suffix) && bytes.HasPrefix(body, []byte(prefix)) && bytes.HasSuffix(body, []byte(suffix))
		if valid {
			_, err = hex.Decode(candidate[:], body[len(prefix):len(body)-len(suffix)])
			valid = err == nil
		}
		if subtle.ConstantTimeCompare(candidate[:], s.secret[:]) != 1 || !valid {
			if s.attempts == 0 {
				s.secret = [32]byte{}
			}
			deny()
			return
		}
		var cookie [32]byte
		if _, err := rand.Read(cookie[:]); err != nil {
			s.secret = [32]byte{}
			s.attempts = 0
			deny()
			return
		}
		s.secret = [32]byte{}
		s.attempts = 0
		if s.setAccess(true) != nil || r.Context().Err() != nil {
			s.revoked.Store(true)
			_ = s.setAccess(false)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		s.id = hex.EncodeToString(cookie[:])
		s.until = time.Now().Add(2 * time.Minute)
		http.SetCookie(w, &http.Cookie{Name: "__Host-lab", Value: s.id, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 120})
		w.WriteHeader(http.StatusNoContent)
	})
}

func runBrowserSession(t *testing.T) {
	s := newSession(t)
	origin, _, _, _, _ := testConsole(t, s)
	out := json.NewEncoder(os.Stdout)
	if err := out.Encode(map[string]string{"origin": origin, "secret": hex.EncodeToString(s.secret[:]), "spki": s.spki, "badOrigin": s.badOrigin, "transport": "local TLS, one-use login"}); err != nil {
		t.Fatal("private pipe")
	}
	defer s.revoked.Store(true)
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func labRequest(method, origin, path, body string) *http.Request {
	r, _ := http.NewRequest(method, origin+path, strings.NewReader(body))
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Sec-Fetch-Dest", "empty")
	if method == "POST" {
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		if path == "/login" {
			r.Header.Set("X-XT12E-Login", "1")
		} else if path == "/logout" {
			r.Header.Set("X-XT12E-Logout", "1")
		}
	}
	return r
}

func labLogin(t *testing.T, s *labSession) string {
	t.Helper()
	const origin = "https://127.0.0.1"
	r := labRequest("POST", origin, "/login", `{"secret":"`+hex.EncodeToString(s.secret[:])+`"}`)
	r.RemoteAddr = "127.0.0.1:1234"
	r.RequestURI = r.URL.Path
	r.TLS = &tls.ConnectionState{}
	w := httptest.NewRecorder()
	panelBoundary("127.0.0.1", s.handler("127.0.0.1", http.NotFoundHandler())).ServeHTTP(w, r)
	cookies := w.Result().Cookies()
	if w.Code != http.StatusNoContent || len(cookies) != 1 {
		t.Fatal("login")
	}
	return cookies[0].Name + "=" + cookies[0].Value
}

func TestLabLocalPanel(t *testing.T) {
	s := newSession(t)
	if os.Getenv("XT12E_GUEST_PANEL") == "1" {
		cmdline, _ := os.ReadFile("/proc/cmdline")
		if !bytes.Contains(cmdline, []byte("rdinit=/init")) {
			t.Fatal("guest required")
		}
		s.core = func(ctx context.Context, data []byte) ([]byte, error) {
			cmd := exec.CommandContext(ctx, "/xt12e", "console-lab")
			cmd.Stdin = bytes.NewReader(data)
			return cmd.Output()
		}
		s.access = func(write bool) error {
			mode := "web-readonly"
			if write {
				mode = "web-write-lab"
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			return exec.CommandContext(ctx, "/xt12e", mode).Run()
		}
	}
	origin, roots, _, _, _ := testConsole(t, s)
	coreStatus := func() Status {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		data, err := s.core(ctx, []byte("XT12E1 status\n"))
		var result Status
		if err != nil || json.Unmarshal(data, &result) != nil {
			t.Fatal("Core status")
		}
		return result
	}
	if coreStatus().Write {
		t.Fatal("write permission exists before login")
	}
	client := http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}}
	defer client.CloseIdleConnections()
	for _, config := range []*tls.Config{
		{RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS13},
		{RootCAs: roots, MinVersion: tls.VersionTLS13, ServerName: "wrong.invalid"},
		{RootCAs: roots, MinVersion: tls.VersionTLS13, Time: func() time.Time { return time.Now().Add(20 * time.Minute) }},
		{RootCAs: roots, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12},
	} {
		bad := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: config}}
		if response, err := bad.Get(origin + "/login"); err == nil {
			response.Body.Close()
			t.Fatal("untrusted server accepted")
		}
		bad.CloseIdleConnections()
	}
	secret := hex.EncodeToString(s.secret[:])
	login := labRequest("POST", origin, "/login", `{"secret":"`+secret+`"}`)
	response, err := client.Do(login)
	if err != nil {
		t.Fatal("login request failed")
	}
	cookies := response.Cookies()
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent || response.TLS == nil || response.TLS.Version != tls.VersionTLS13 || len(response.TLS.VerifiedChains) == 0 || len(cookies) != 1 {
		t.Fatal("login or TLS verification")
	}
	cookie := cookies[0]
	if cookie.Name != "__Host-lab" || cookie.Value == "" || cookie.Value == secret || cookie.Path != "/" || cookie.Domain != "" || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.MaxAge != 120 {
		t.Fatal("session cookie attributes")
	}
	c := cookie.Name + "=" + cookie.Value
	replay, err := client.Do(labRequest("POST", origin, "/login", `{"secret":"`+secret+`"}`))
	if err != nil || replay.StatusCode != http.StatusForbidden {
		t.Fatal("login replay")
	}
	replay.Body.Close()
	var status Status
	call := func(action, data, cookie string, want int) {
		t.Helper()
		method, path := "GET", "/user/"+stateName
		if action != "status" {
			method, path = "POST", "/xt12e.cgi"
		}
		r, _ := http.NewRequest(method, origin+path, strings.NewReader(data))
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Dest", "empty")
		if cookie != "" {
			r.Header.Set("Cookie", cookie)
		}
		if method == "POST" {
			r.Header.Set("Origin", origin)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("If-Match", strconv.Quote(status.Revision))
			r.Header.Set("X-XT12E-Token", status.Token)
			r.Header.Set("X-XT12E-Request", strings.Repeat("b", 32))
			r.Header.Set("X-XT12E-Action", action)
		}
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal("HTTPS request", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("HTTP %s %d", action, resp.StatusCode)
		}
		if want == 200 {
			var got Status
			if json.NewDecoder(resp.Body).Decode(&got) != nil || !got.Verified || !got.Write {
				t.Fatalf("%s rejected: %s", action, got.Error)
			}
			status = got
		}
	}
	for _, bad := range []string{"", "__Host-lab=wrong", c + "; " + c} {
		call("status", "", bad, 403)
	}
	call("status", "", c, 200)
	old := status.Revision
	// Change only a dormant, synthetically named group. No key material.
	const payload = `{"version":1,"groups":[{"id":"lab","domains":["group.example"]}],"rules":[]}`
	data := payload + strings.Repeat(" ", maxConfig-len(payload))
	call("save", data, c, 200)
	if status.Revision == old {
		t.Fatal("save")
	}
	call("rollback", "{}", c, 200)
	if status.Revision != old {
		t.Fatal("rollback")
	}
	logout := labRequest("POST", origin, "/logout", "{}")
	logout.Header.Set("Cookie", c)
	response, err = client.Do(logout)
	if err != nil || response.StatusCode != http.StatusNoContent || len(response.Cookies()) != 1 || response.Cookies()[0].MaxAge >= 0 {
		t.Fatal("logout")
	}
	response.Body.Close()
	call("status", "", c, 403)
	call("save", data, c, 403)
	if coreStatus().Write {
		t.Fatal("write permission survived logout")
	}
	q := webCall{action: "save", token: status.Token, match: strconv.Quote(status.Revision), request: strings.Repeat("d", 32), length: len(data)}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := s.core(ctx, q.frame([]byte(data))); err == nil {
		t.Fatal("Core accepted a write after logout")
	}
	if os.Getenv("XT12E_GUEST_PANEL") == "1" {
		if _, err := os.Stat("/tmp/xt12e/write-lease"); !os.IsNotExist(err) {
			t.Fatal("guest write lease survived logout")
		}
	}
	t.Log("PASS verified TLS 1.3, one-use login, private status, 32768, rollback, HTTP logout")
}

func serveLab(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	r.RemoteAddr = "127.0.0.1:1234"
	r.RequestURI = r.URL.RequestURI()
	r.TLS = &tls.ConnectionState{}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestLabLoginGuards(t *testing.T) {
	const origin = "https://127.0.0.1"
	s := newSession(t)
	secret := hex.EncodeToString(s.secret[:])
	h := panelBoundary("127.0.0.1", s.handler("127.0.0.1", http.NotFoundHandler()))
	request := func() *http.Request { return labRequest("POST", origin, "/login", `{"secret":"`+secret+`"}`) }
	for _, change := range []func(*http.Request){
		func(r *http.Request) { r.Host = "foreign.invalid" },
		func(r *http.Request) { r.Header.Del("Origin") },
		func(r *http.Request) { r.Header.Set("Origin", "https://foreign.invalid") },
		func(r *http.Request) { r.Header.Add("Origin", origin) },
		func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") },
		func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") },
		func(r *http.Request) { r.Header.Del("X-XT12E-Login") },
		func(r *http.Request) { r.URL.RawQuery = "x=1" },
		func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") },
		func(r *http.Request) { r.ContentLength = -1 },
	} {
		r := request()
		change(r)
		if serveLab(h, r).Code != http.StatusForbidden {
			t.Fatal("login CSRF/boundary")
		}
	}
	remote := request()
	remote.RemoteAddr = "203.0.113.1:1234"
	remote.RequestURI = remote.URL.Path
	remote.TLS = &tls.ConnectionState{}
	remote.Header.Set("X-Forwarded-For", "127.0.0.1")
	denied := httptest.NewRecorder()
	h.ServeHTTP(denied, remote)
	if denied.Code != http.StatusForbidden {
		t.Fatal("remote login trusted forwarding header")
	}
	w := serveLab(h, request())
	if w.Code != http.StatusNoContent || len(w.Result().Cookies()) != 1 {
		t.Fatal("valid login after rejected cross-origin requests")
	}
	cookie := w.Result().Cookies()[0]
	if serveLab(h, request()).Code != http.StatusForbidden {
		t.Fatal("replay")
	}
	logout := func() *http.Request {
		r := labRequest("POST", origin, "/logout", "{}")
		r.AddCookie(cookie)
		return r
	}
	for _, change := range []func(*http.Request){
		func(r *http.Request) { r.Header.Set("Origin", "https://foreign.invalid") },
		func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		func(r *http.Request) { r.Header.Add("X-XT12E-Logout", "1") },
		func(r *http.Request) { r.AddCookie(cookie) },
	} {
		r := logout()
		change(r)
		if serveLab(h, r).Code != http.StatusForbidden || !s.authorized(logout()) {
			t.Fatal("logout CSRF")
		}
	}
	if serveLab(h, logout()).Code != http.StatusNoContent || s.authorized(logout()) || serveLab(h, logout()).Code != http.StatusForbidden {
		t.Fatal("logout revocation or replay")
	}

	limited := newSession(t)
	good := hex.EncodeToString(limited.secret[:])
	wrong := "0" + good[1:]
	if wrong == good {
		wrong = "1" + good[1:]
	}
	limitedHandler := panelBoundary("127.0.0.1", limited.handler("127.0.0.1", http.NotFoundHandler()))
	for i := 0; i < 5; i++ {
		if serveLab(limitedHandler, labRequest("POST", origin, "/login", `{"secret":"`+wrong+`"}`)).Code != http.StatusForbidden {
			t.Fatal("wrong secret")
		}
	}
	if serveLab(limitedHandler, labRequest("POST", origin, "/login", `{"secret":"`+good+`"}`)).Code != http.StatusForbidden {
		t.Fatal("attempt limit")
	}
	expired := newSession(t)
	good = hex.EncodeToString(expired.secret[:])
	expired.loginUntil = time.Now().Add(-time.Second)
	if serveLab(panelBoundary("127.0.0.1", expired.handler("127.0.0.1", http.NotFoundHandler())), labRequest("POST", origin, "/login", `{"secret":"`+good+`"}`)).Code != http.StatusForbidden {
		t.Fatal("expired secret")
	}
}

func TestLabLoginRace(t *testing.T) {
	const origin = "https://127.0.0.1"
	s := newSession(t)
	secret := hex.EncodeToString(s.secret[:])
	h := panelBoundary("127.0.0.1", s.handler("127.0.0.1", http.NotFoundHandler()))
	var successes atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			w := serveLab(h, labRequest("POST", origin, "/login", `{"secret":"`+secret+`"}`))
			if w.Code == http.StatusNoContent {
				successes.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatal("one-use secret issued more than one session")
	}
}

func TestLabAccessFailures(t *testing.T) {
	const origin = "https://127.0.0.1"
	s := newSession(t)
	secret := hex.EncodeToString(s.secret[:])
	granted := false
	s.access = func(write bool) error {
		if write {
			granted = true
			return errors.New("synthetic grant failure")
		}
		granted = false
		return nil
	}
	h := panelBoundary("127.0.0.1", s.handler("127.0.0.1", http.NotFoundHandler()))
	w := serveLab(h, labRequest("POST", origin, "/login", `{"secret":"`+secret+`"}`))
	if w.Code != http.StatusServiceUnavailable || len(w.Result().Cookies()) != 0 || granted || !s.revoked.Load() {
		t.Fatal("failed grant left an authenticated session or permission")
	}
	if serveLab(h, labRequest("POST", origin, "/login", `{"secret":"`+secret+`"}`)).Code != http.StatusForbidden {
		t.Fatal("failed grant allowed replay")
	}

	s = newSession(t)
	failRevoke := false
	s.access = func(write bool) error {
		if write {
			granted = true
			return nil
		}
		if failRevoke {
			failRevoke = false
			return errors.New("synthetic revoke failure")
		}
		granted = false
		return nil
	}
	cookie := labLogin(t, s)
	h = panelBoundary("127.0.0.1", s.handler("127.0.0.1", http.NotFoundHandler()))
	failRevoke = true
	logout := labRequest("POST", origin, "/logout", "{}")
	logout.Header.Set("Cookie", cookie)
	w = serveLab(h, logout)
	if w.Code != http.StatusServiceUnavailable || !granted || !s.revoked.Load() || len(w.Result().Cookies()) != 1 || w.Result().Cookies()[0].MaxAge >= 0 {
		t.Fatal("failed revoke was reported as success")
	}
	if s.close() != nil || granted {
		t.Fatal("cleanup did not retry revoke")
	}
}

func TestLabLogoutWaitsForWrite(t *testing.T) {
	const origin = "https://127.0.0.1"
	s := newSession(t)
	cookie := labLogin(t, s)
	started, release, completed := make(chan struct{}), make(chan struct{}), make(chan struct{})
	requestID := strings.Repeat("a", 32)
	panel := panelServerPage("127.0.0.1", &tls.Config{}, s.authorized, func(context.Context, []byte) ([]byte, error) {
		close(started)
		<-release
		close(completed)
		return json.Marshal(Status{Owner: "xt12e-v1", Version: version, Receipt: requestID})
	}, nil, func(inner http.Handler) http.Handler { return s.handler("127.0.0.1", inner) })
	h := panel.Handler
	write := labRequest("POST", origin, "/xt12e.cgi", "{}")
	write.Header.Set("Cookie", cookie)
	write.Header.Set("X-XT12E-Action", "save")
	write.Header.Set("X-XT12E-Token", strings.Repeat("b", 32))
	write.Header.Set("If-Match", strconv.Quote(strings.Repeat("c", 32)))
	write.Header.Set("X-XT12E-Request", requestID)
	writeResult := make(chan int, 1)
	go func() { writeResult <- serveLab(h, write).Code }()
	<-started
	logout := labRequest("POST", origin, "/logout", "{}")
	logout.Header.Set("Cookie", cookie)
	logoutResult := make(chan int, 1)
	go func() { logoutResult <- serveLab(h, logout).Code }()
	select {
	case <-logoutResult:
		t.Fatal("logout returned before admitted write completed")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if <-writeResult != http.StatusOK || <-logoutResult != http.StatusNoContent {
		t.Fatal("write/logout ordering")
	}
	select {
	case <-completed:
	default:
		t.Fatal("logout before commit")
	}
	read := labRequest("GET", origin, "/user/"+stateName, "")
	read.Header.Set("Cookie", cookie)
	if serveLab(h, read).Code != http.StatusForbidden {
		t.Fatal("session survived logout")
	}
}

func TestPanelIsolation(t *testing.T) {
	s := newSession(t)
	cookie := labLogin(t, s)
	svc := panelServer("127.0.0.1", &tls.Config{}, s.authorized, func(context.Context, []byte) ([]byte, error) { t.Fatal("unexpected access"); return nil, nil })
	check := func(remote string) {
		r := httptest.NewRequest("GET", "https://127.0.0.1/user/"+stateName, nil)
		r.RequestURI = r.URL.Path
		r.RemoteAddr = remote
		r.Header.Set("Cookie", cookie)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Dest", "empty")
		r.Header.Set("X-Forwarded-For", "127.0.0.1")
		w := httptest.NewRecorder()
		svc.Handler.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatal("boundary", w.Code)
		}
	}
	check("203.0.113.1:1234")
	check("192.168.3.2:1234")
	s.mu.Lock()
	s.until = time.Now().Add(-time.Second)
	s.mu.Unlock()
	check("127.0.0.1:1234")
}

func TestPrivateSnapshotAndExpiry(t *testing.T) {
	l := fixture(t)
	pub, priv := filepath.Join(l.web, stateName), filepath.Join(l.ram, stateName)
	if err := l.applyInput("import-lab", []byte(namedPolicy)); err != nil {
		t.Fatal(err)
	}
	old, _ := os.ReadFile(priv)
	writeFixture(t, pub, string(old)) // migration from lab.5
	if !l.statusSafe() || l.apply("sync") != nil {
		t.Fatal("status migration")
	}
	public, err := os.ReadFile(pub)
	var fields map[string]any
	if err != nil || json.Unmarshal(public, &fields) != nil || len(fields) != 4 || fields["owner"] != "xt12e-public-v1" || fields["time"] == nil || fields["version"] != version || fields["verified"] != true {
		t.Fatal("nonpublic fields")
	}
	if err := l.webMode(false); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(l.ram, "api-lab"), owner)
	if l.webWriter() {
		t.Fatal("legacy lease")
	}
	now, _ := uptime()
	for _, bad := range []string{"-1", "bad", strconv.FormatInt(now+60, 10), strconv.FormatInt(now-leaseSeconds, 10)} {
		writeFixture(t, filepath.Join(l.ram, "write-lease"), bad)
		report, e := l.consoleReply(webCall{action: "status"}, nil)
		if e != nil || bytes.Contains(report, []byte(`"write":true`)) || l.send("save", emptyJSON) == nil || l.apply("sync") != nil || l.status().Write {
			t.Fatal("stale authorization")
		}
	}
	if l.webMode(true) != nil || l.apply("check") != nil || !l.status().Write || l.apply("disable") != nil || l.webWriter() {
		t.Fatal("disable failed to revoke")
	}
	for _, p := range []string{pub, priv} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatal("snapshot survived disable")
		}
	}
}

func TestRevokeWhileReading(t *testing.T) {
	s := newSession(t)
	cookie := labLogin(t, s)
	svc := panelServer("127.0.0.1", &tls.Config{}, s.authorized, func(context.Context, []byte) ([]byte, error) {
		s.revoked.Store(true)
		return json.Marshal(Status{Owner: "xt12e-v1", Version: version})
	})
	r := httptest.NewRequest("GET", "https://127.0.0.1/user/"+stateName, nil)
	r.RequestURI = r.URL.Path
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("Cookie", cookie)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Sec-Fetch-Dest", "empty")
	w := httptest.NewRecorder()
	svc.Handler.ServeHTTP(w, r)
	if !s.revoked.Load() || w.Code != 403 || w.Body.Len() != 0 {
		t.Fatal("response after logout")
	}
}

func TestSnapshotConflict(t *testing.T) {
	l := fixture(t)
	if err := l.apply("sync"); err != nil {
		t.Fatal(err)
	}
	pub := filepath.Join(l.web, stateName)
	writeFixture(t, pub, "foreign")
	if err := l.send("save", sample); err == nil {
		t.Fatal("published despite conflict")
	}
	if p, err := l.stored("rules.json"); err != nil || len(p.Config.Rules) != 0 {
		t.Fatal("mutated disk")
	}
	if err := l.apply("check"); err == nil || l.status().Verified {
		t.Fatal("stale verified status")
	}
	if b, err := os.ReadFile(pub); err != nil || string(b) != "foreign" {
		t.Fatal("foreign file")
	}
	if l.setAccess(true) == nil || l.webWriter() {
		t.Fatal("lease survived failure")
	}
	l.nvram["buildno"] = "102.99"
	if l.setAccess(true) == nil || l.webWriter() {
		t.Fatal("grant on unqualified release")
	}
}

func TestManagedPageWhitespace(t *testing.T) {
	const start = "\n    <script>\n"
	page := string(managedPage())
	original, raw, ok := strings.Cut(string(pageTemplate), start)
	if !ok || strings.Contains(raw, start) || strings.Contains(raw, "\\\n") || strings.Contains(raw, "\\`") {
		t.Fatal("review inline script indentation before using escaped continuations or backticks")
	}
	_, form, ok := strings.Cut(original, "<textarea")
	form, _, _ = strings.Cut(form, "<script")
	if !ok || !strings.Contains(page, "<textarea"+form) {
		t.Fatal("text input changed")
	}
	_, packed, ok := strings.Cut(page, start)
	expected, got := strings.Split(raw, "`"), strings.Split(packed, "`")
	if !ok || len(expected)%2 != 1 || len(expected) != len(got) {
		t.Fatal("inline script or template delimiters changed")
	}
	for i, s := range expected {
		if i%2 == 1 {
			if got[i] != s {
				t.Fatal("template literal changed")
			}
			continue
		}
		lines, edited := strings.Split(s, "\n"), strings.Split(got[i], "\n")
		if len(lines) != len(edited) {
			t.Fatal("line breaks changed")
		}
		for j, line := range lines {
			if edited[j] != line && (i > 0 && j == 0 || edited[j] != strings.TrimLeft(line, " ")) {
				t.Fatal("unexpected script edit")
			}
		}
	}
}

// Export exactly the same embedded bytes that the managed installation
// serves. Never interpolate a running router's state into the offline file.
func TestPanelArtifact(t *testing.T) {
	b := managedPage()
	if len(b) > 256<<10 || bytes.Contains(b, []byte(`<script src=`)) || !bytes.Contains(b, policyScript) || !bytes.Contains(b, qrDecoder) {
		t.Fatal("panel not self contained")
	}
	if os.Getenv("XT12E_EXPORT_HTML") != "1" {
		return
	}
	_, label, ok := strings.Cut(version, "-")
	if !ok || !strings.HasPrefix(label, "lab.") {
		t.Fatal("expected a lab build")
	}
	dir := filepath.Join("out", label)
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, "xt12e-"+version+".html"), b, 0600); e != nil {
		t.Fatal(e)
	}
	t.Logf("standalone panel %d bytes", len(b))
}
