package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const namedPolicy = `{"version":1,"connections":[{"id":"north","name":"Work 1","slot":"wgc1","enabled":true},{"id":"south","name":"Backup","slot":"wgc2","enabled":true}],"groups":[{"id":"tv","name":"Video","domains":["media.example","cdn.media.example"]}],"rules":[{"id":"first","priority":1,"enabled":true,"target":"@tv","via":"north","backup":"south","fallback":"block"}]}`

func TestConnectionSelection(t *testing.T) {
	p := mustPolicy(t, namedPolicy)
	m := p.Matches[0]
	if m.Via != "wgc1" || m.Backup != "wgc2" || len(p.routes()) != 4 || p.Config.Rules[0].Via != "north" || p.Config.Rules[0].Backup != "south" {
		t.Fatal("unstable binding")
	}
	c := ctx()
	for _, tc := range []struct {
		a, b Link
		want string
	}{
		{Link{Configured: true, Ready: true, Recent: false}, Link{Configured: true, Ready: true, Recent: true}, "wgc1"},
		{Link{Configured: true, Ready: false, Recent: false}, Link{Configured: true, Ready: true, Recent: true}, "wgc2"},
		{Link{}, Link{Configured: true, Ready: true, Recent: false}, "wgc1"},
		{Link{}, Link{Configured: true, Ready: false, Recent: true}, "wgc1"},
		{Link{}, Link{Configured: false, Ready: true, Recent: true}, "wgc1"},
		{Link{}, Link{}, "wgc1"},
	} {
		c.Links["wgc1"], c.Links["wgc2"] = tc.a, tc.b
		if m.via(c) != tc.want || !strings.Contains(p.firewall(c), "! -o "+tc.want+" -m set") {
			t.Fatal(tc)
		}
	}
	l := fixture(t)
	l.nvram["wgc1_aips"] = "0.0.0.0/0, ::/0"
	if _, err := l.inspect(p, c.Links); err != nil {
		t.Fatal(err)
	}
	l.nvram["wgc2_nat"] = "0"
	if _, err := l.inspect(p, c.Links); err == nil {
		t.Fatal("backup bypassed validation")
	}
	for _, bad := range [][2]string{{"wgc2", "wgc1"}, {"south", "north"}, {"north", "wan"}, {"Backup", "<b>"}, {"Video", "a\nb"}, {"north", "wgc6"}, {`"slot":"wgc1","enabled":true`, `"slot":"wgc1","enabled":false`}, {`"backup":"south"`, `"backup":"wgc1"`}, {`"backup":"south"`, `"backup":"missing"`}, {`"fallback":"block"`, `"fallback":"wan"`}, {`"slot":"wgc2"`, `"slot":"wgc2","key":"unknown"`}, {`"backup":"south"`, `"backup":""`}} {
		if _, err := parse([]byte(strings.ReplaceAll(namedPolicy, bad[0], bad[1]))); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	rawSlot := strings.Replace(namedPolicy, `"via":"north"`, `"via":"wgc1"`, 1)
	if _, err := parse([]byte(strings.Replace(rawSlot, "true", "false", 1))); err == nil {
		t.Fatal("disabled alias")
	}
}

func TestSuffixEquivalence(t *testing.T) {
	a := mustPolicy(t, namedPolicy)
	b := mustPolicy(t, strings.Replace(namedPolicy, `,"cdn.media.example"`, "", 1))
	if a.DNS != b.DNS || a.Sets[0] != b.Sets[0] || len(a.Config.Groups[0].Domains) != 2 {
		t.Fatal("redundant suffix destroyed cache or config")
	}
	l := fixture(t)
	if err := l.applyInput("import-lab", rawPolicy(a)); err != nil {
		t.Fatal(err)
	}
	pid, count := l.dnsPID(), l.k.writes
	if err := l.applyInput("import-lab", rawPolicy(b)); err != nil || l.dnsPID() != pid || l.k.writes != count {
		t.Fatal("unnecessary replacement", err)
	}
}
func TestGuardAndPriority(t *testing.T) {
	p := mustPolicy(t, strings.Replace(sample, `"priority":10`, `"priority":35`, 1))
	f := p.firewall(ctx())
	if !strings.Contains(f, "-o wgc1 -m set --match-set "+p.Matches[0].Set+" dst -j RETURN") ||
		!strings.Contains(f, "-m mark ! --mark 0x0/0xf000 -j RETURN") {
		t.Fatal("gate lost")
	}
}
func TestSyncReadback(t *testing.T) {
	l := fixture(t)
	if err := l.applyInput("import-lab", []byte(sample)); err != nil {
		t.Fatal(err)
	}
	j := l.network().journal
	first, err := os.Stat(j)
	if err != nil {
		t.Fatal(err)
	}
	count := l.k.writes
	if err := l.apply("sync"); err != nil {
		t.Fatal(err)
	}
	if last, e := os.Stat(j); e != nil || !os.SameFile(first, last) || count != l.k.writes || !l.status().Verified {
		t.Fatal("idle rewrite")
	}
	delete(l.k.rules, 13000)
	if err := l.apply("sync"); err != nil || len(l.k.rules) != 4 {
		t.Fatal("repair", err)
	}
	l.nvram["ipv6_service"] = "native"
	if err := l.apply("sync"); err == nil || l.status().Verified {
		t.Fatal("missed IPv6 change")
	}
}
func TestSyncChangeDuringReadback(t *testing.T) {
	l := fixture(t)
	if err := l.applyInput("import-lab", []byte(namedPolicy)); err != nil {
		t.Fatal(err)
	}
	l.run = func(cmd, in string) (string, error) {
		if cmd == "iptables -t mangle -S" {
			l.main = strings.Replace(l.main, "eth0", "eth1", 1)
		}
		return l.execute(cmd, in)
	}
	if err := l.apply("sync"); err == nil || l.status().Verified || l.status().Error != "system_changed" {
		t.Fatal("stale WAN verification", err)
	}
	if err := l.apply("sync"); err != nil || !l.status().Verified || !strings.Contains(l.k.table, "! -o eth1") {
		t.Fatal("WAN did not converge", err)
	}
}
func TestWebFailureResponse(t *testing.T) {
	l := fixture(t)
	if err := l.apply("sync"); err != nil {
		t.Fatal(err)
	}
	q := l.message("save", namedPolicy)
	l.nvram["wgc2_nat"] = "0"
	data, e := l.webReply(q, []byte(namedPolicy))
	var s Status
	if e != nil || json.Unmarshal(data, &s) != nil || s.Receipt != q.request || s.Verified || s.Error != "wg_settings" || len(s.Config.Rules) != 0 {
		t.Fatal("error receipt", e)
	}
	if b, e := l.webReply(q, []byte(namedPolicy)); e == nil || b != nil {
		t.Fatal("error response replay")
	}
}
func TestRollbackGeneration(t *testing.T) {
	l := fixture(t)
	if err := l.applyInput("import-lab", []byte(sample)); err != nil {
		t.Fatal(err)
	}
	q := l.message("rollback", "{}")
	writeFixture(t, filepath.Join(l.home, "previous.json"), namedPolicy)
	if _, err := l.webReply(q, []byte("{}")); err == nil {
		t.Fatal("unreviewed rollback")
	}
}
func TestRetainLegacyHookAfterFailedUpgrade(t *testing.T) {
	for _, failure := range []string{"boot", "backup"} {
		l := installerLab(t)
		if e := l.deploy([]byte("previous")); e != nil {
			t.Fatal(e)
		}
		file := filepath.Join(l.hooks, retired.name)
		if e := os.WriteFile(file, []byte(ownHeader+retired.block()), 0755); e != nil {
			t.Fatal(e)
		}
		if failure == "boot" {
			l.cron = ""
			l.noCron = true
		} else if err := os.Mkdir(filepath.Join(l.home, "previous.bin"), 0700); err != nil {
			t.Fatal(err)
		}
		if e := l.deploy([]byte("new")); e == nil {
			t.Fatal("missing failure")
		}
		for path, want := range map[string]string{file: ownHeader + retired.block(), filepath.Join(l.home, "xt12e"): "previous"} {
			if b, err := os.ReadFile(path); err != nil || string(b) != want {
				t.Fatal("lost prior installation", failure, err)
			}
		}
	}
}
func TestEmbeddedQR(t *testing.T) {
	page := managedPage()
	if bytes.Contains(page, []byte(` src="policy.js"`)) || bytes.Contains(page, []byte("vendor/qr.js")) || bytes.Count(page, []byte("globalThis.xt12ReadQR =")) != 1 ||
		bytes.Contains(page, []byte("<%")) || bytes.Contains(bytes.ToLower(qrDecoder), []byte("</script")) || len(page) > 256*1024 {
		t.Fatal("embedded page")
	}
}
func TestWebBoundary(t *testing.T) {
	l := fixture(t)
	if err := l.apply("sync"); err != nil {
		t.Fatal(err)
	}
	data := namedPolicy + strings.Repeat(" ", maxConfig-len(namedPolicy))
	q := l.message("save", data)
	body := []byte(data)
	frame := q.frame(body)
	for _, bad := range [][]byte{append(frame, ' '), frame[:len(frame)-1]} {
		if _, _, err := parseFrame(bad); err == nil {
			t.Fatal("framing")
		}
	}
	pipe, w := io.Pipe()
	if _, err := readRequest(pipe, maxConfig+129, time.Millisecond); err == nil {
		t.Fatal("timeout")
	}
	w.Close()
	if _, _, err := parseFrame(frame); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*webCall){
		func(z *webCall) { z.match = strconv.Quote(strings.Repeat("f", 32)) },
		func(z *webCall) { z.token = strings.Repeat("b", 32) },
	} {
		bad := q
		mutate(&bad)
		if l.submit(bad, body) == nil {
			t.Fatal("stale authorization")
		}
	}
	if e := l.submit(q, body); e != nil || l.status().Receipt != q.request || len(l.status().Config.Connections) != 2 {
		t.Fatal(e)
	}
	if l.submit(q, body) == nil {
		t.Fatal("replay")
	}
	old := l.message("save", emptyJSON)
	writeFixture(t, filepath.Join(l.home, "rules.json"), sample)
	if l.submit(old, []byte(emptyJSON)) == nil {
		t.Fatal("changed on disk")
	}
	if e := l.webMode(false); e != nil {
		t.Fatal(e)
	}
	writeFixture(t, filepath.Join(l.home, "web-write"), owner)
	if l.webWriter() || l.send("save", emptyJSON) == nil {
		t.Fatal("old addon marker authorized API")
	}
}
func TestUpgradeRetiresOnlyOurHook(t *testing.T) {
	l := installerLab(t)
	if err := l.install([]byte("a")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(l.hooks, retired.name)
	base := "#!/bin/sh\necho preserved\n"
	if e := os.WriteFile(path, []byte(base+retired.block()), 0755); e != nil {
		t.Fatal(e)
	}
	writeFixture(t, l.custom, "foreign contents\n")
	if err := l.deploy([]byte("b")); err != nil {
		t.Fatal(err)
	}
	for f, want := range map[string]string{path: base, l.custom: "foreign contents\n"} {
		if got, e := os.ReadFile(f); e != nil || !bytes.Equal(got, []byte(want)) {
			t.Fatal(f, e)
		}
	}
}

func FuzzWebHeaders(f *testing.F) {
	f.Add("32768", "save")
	f.Add("-1", "exec")
	f.Fuzz(func(t *testing.T, size, action string) {
		token := strings.Repeat("a", 32)
		q, err := parseCall(action, token, strconv.Quote(token), token, size)
		if err == nil && (q.length > maxConfig || q.length < 2 || strconv.Itoa(q.length) != size || action != "save" && action != "rollback" && action != "route") {
			t.Fatal("untrusted request")
		}
	})
}
