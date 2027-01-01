package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBoundedOutput(t *testing.T) {
	var w commandOutput
	if _, e := w.Write(make([]byte, 256*1024)); e != nil {
		t.Fatal(e)
	}
	if _, e := w.Write([]byte("x")); e == nil {
		t.Fatal("unbounded output")
	}
}
func TestBootDiagnostics(t *testing.T) {
	l := installerLab(t)
	if err := l.install([]byte("binary")); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(l.home, "rules.json"), "broken")
	if l.boot() == nil || l.status().Error != "stored_config" || l.status().Write {
		t.Fatal("false success on broken config")
	}
	if _, err := os.Stat(filepath.Join(l.web, "user1.asp")); err != nil {
		t.Fatal("diagnostics missing")
	}
}
func TestOrphanPreference(t *testing.T) {
	k := kernel()
	k.rules[13001] = "13001: from all fwmark 0xa000/0xf000 iif br0 prohibit"
	n := k.network(t)
	if err := n.switchTo(Policy{}, ctx()); err == nil || len(k.rules) != 1 || k.writes != 0 {
		t.Fatal("orphaned RPDB entry")
	}
}
func TestRetireAfterCommit(t *testing.T) {
	for _, failure := range []string{"full", "storage", "cleanup"} {
		l := fixture(t)
		if err := l.applyInput("import-lab", []byte(sample)); err != nil {
			t.Fatal(err)
		}
		p := mustPolicy(t, sample)
		changed := strings.Replace(sample, `"cdn.example"`, `"mail.example"`, 1)
		removed := p.Matches[1].Set
		retained := p.Matches[0].Set
		deleted := false
		l.run = func(cmd, in string) (string, error) {
			if cmd == "ipset destroy "+removed {
				if failure == "cleanup" {
					return "", errors.New("cleanup")
				}
				deleted = true
			}
			out, e := l.execute(cmd, in)
			if cmd == "ipset list -terse" && failure == "full" {
				head, tail, _ := strings.Cut(out, "Name: "+retained)
				out = head + "Name: " + retained + strings.Replace(tail, "entries: 0", "entries: 2048", 1)
			}
			return out, e
		}
		if failure == "storage" {
			path := filepath.Join(l.home, "previous.json")
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
		}
		if err := l.applyInput("import-lab", []byte(changed)); err == nil || deleted || l.status().Verified {
			t.Fatal(failure, err, deleted)
		}
		want := sample
		if failure == "cleanup" {
			want = changed
		}
		if l.status().Revision != revision(mustPolicy(t, want)) {
			t.Fatal("incorrect committed policy", failure)
		}
		l.run = l.execute
		if err := l.apply("sync"); err != nil || len(l.k.sets) != 4 {
			t.Fatal(failure, err)
		}
	}
}
func TestFailedUpgradeRestoresExecutable(t *testing.T) {
	l := installerLab(t)
	if err := l.deploy([]byte("prior")); err != nil {
		t.Fatal(err)
	}
	l.cron = ""
	l.noCron = true
	if err := l.deploy([]byte("new")); err == nil || !strings.Contains(err.Error(), "binary_restored") {
		t.Fatal("expected recovery", err)
	}
	b, err := os.ReadFile(filepath.Join(l.home, "xt12e"))
	if err != nil || string(b) != "prior" {
		t.Fatal("changed binary")
	}
	for _, root := range []string{l.ram, l.web} {
		if _, e := os.Stat(filepath.Join(root, stateName)); !os.IsNotExist(e) {
			t.Fatal("orphaned snapshot")
		}
	}
	l.noCron = false
	if err := l.boot(); err != nil {
		t.Fatal(err)
	}
}
func TestDeviceCatchAll(t *testing.T) {
	const all = `{"version":1,"groups":[],"rules":[{"id":"device","priority":900,"enabled":true,"target":"*","source":"192.168.10.2","via":"wgc1","fallback":"block"}]}`
	f := mustPolicy(t, all).firewall(ctx())
	if !strings.Contains(f, "-A X12E_GUARD -s 192.168.10.2/32 ! -o wgc1 -j DROP") || strings.Contains(f, "-A X12E_GUARD ! -s") || strings.Contains(f, "invalid") {
		t.Fatal("unprotected device")
	}
	for _, bad := range []string{strings.Replace(all, `"source":"192.168.10.2",`, "", 1), strings.Replace(all, "block", "wan", 1), strings.Replace(all, "wgc1", "wan", 1)} {
		if _, err := parse([]byte(bad)); err == nil {
			t.Fatal("unsafe default")
		}
	}
}

func TestInspectSet(t *testing.T) {
	p := mustPolicy(t, sample)
	k := kernel()
	n := k.network(t)
	if err := n.switchTo(p, ctx()); err != nil {
		t.Fatal(err)
	}
	before := k.writes
	for _, pair := range [][2]string{{"family inet", "family inet6"}, {"maxelem 2048", "maxelem 1024"}, {"hash:ip", "bitmap:ip"}, {"timeout 3600", "timeout 1"}, {"timeout 3600", "timeout 3600 forceadd"}, {"entries: 0", "entries: 2048"}} {
		n.run = func(cmd, in string) (string, error) {
			out, err := k.run(cmd, in)
			if cmd == "ipset list -terse" {
				out = strings.ReplaceAll(out, pair[0], pair[1])
			}
			return out, err
		}
		if err := n.verify(p, ctx()); err == nil {
			t.Fatal(pair)
		}
		if pair[0] != "entries: 0" && n.switchTo(Policy{}, ctx()) == nil {
			t.Fatal("adopted mismatched set")
		}
	}
	if before != k.writes {
		t.Fatal("wrote conflicting state")
	}
	writeFixture(t, n.journal, `{}`)
	if err := n.switchTo(Policy{}, ctx()); err == nil {
		t.Fatal("missing ownership ledger")
	}
	if err := os.Remove(n.journal); err != nil {
		t.Fatal(err)
	}
	if err := n.switchTo(Policy{}, ctx()); err == nil || k.writes != before {
		t.Fatal("unowned network reported removed")
	}
}

func TestReadOnlyAndLifecycle(t *testing.T) {
	l := installerLab(t)
	menu := filepath.Join(filepath.Dir(l.ram), "menuTree.js")
	writeFixture(t, menu, "other menu")
	writeFixture(t, l.custom, "other do not remove\n")
	if err := l.deploy([]byte("binary")); err != nil {
		t.Fatal(err)
	}
	if l.status().Write || !l.status().Verified || l.webMode(true) != nil {
		t.Fatal("adopted shared file")
	}
	if err := l.applyInput("import-lab", []byte(sample)); err != nil {
		t.Fatal(err)
	}
	rev := l.status().Revision
	if err := l.apply("disable"); err != nil {
		t.Fatal(err)
	}
	if err := l.boot(); err != nil || l.status().Owner != "" || len(l.k.rules) != 0 || l.setAccess(true) == nil || l.webWriter() {
		t.Fatal("persistent disable", err)
	}
	l.nvram["ipv6_service"] = "native"
	if err := l.apply("enable"); err == nil || len(l.k.rules) != 0 {
		t.Fatal("unsupported enable")
	}
	l.nvram["ipv6_service"] = "disabled"
	if err := l.apply("enable"); err != nil || !l.status().Verified || l.status().Revision != rev || l.status().Write || len(l.k.rules) != 4 {
		t.Fatal("resume", err)
	}
	delete(l.k.rules, 13000)
	before := l.k.writes
	if err := l.apply("check"); err == nil || l.status().Verified || l.status().Error != "state_drift" || l.k.writes != before {
		t.Fatal("false success or mutation")
	}
	if err := l.apply("sync"); err != nil || len(l.k.rules) != 4 {
		t.Fatal("restore", err)
	}
	if err := l.uninstall(); err != nil {
		t.Fatal(err)
	}
	for f, want := range map[string]string{menu: "other menu", l.custom: "other do not remove\n"} {
		if b, err := os.ReadFile(f); err != nil || string(b) != want {
			t.Fatal("changed another addon")
		}
	}
}

func TestResolverReconcile(t *testing.T) {
	l := fixture(t)
	if err := l.applyInput("import-lab", []byte(sample)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"ipset=/host.example/other", "conf-file=/tmp/x", "conf-dir=/etc/sample", "conf-script=/tmp/other", " nftset =x"} {
		if standaloneDNS("domain-needed\n" + bad + "\n") {
			t.Fatal("unchecked secondary config")
		}
	}
	if !standaloneDNS("#conf-dir=/comment\n") {
		t.Fatal("comment")
	}
	dead := true
	restarts := 0
	l.run = func(cmd, in string) (string, error) {
		if cmd == "pidof dnsmasq" && dead {
			return "", errors.New("stopped")
		}
		if cmd == "service restart_dnsmasq" {
			restarts++
			dead = false
		}
		return l.execute(cmd, in)
	}
	if err := l.apply("check"); err == nil || l.status().Error != "dns_drift" {
		t.Fatal("dead resolver accepted")
	}
	if err := l.apply("sync"); err != nil || restarts != 1 {
		t.Fatal("restart", err)
	}
	l.k.sets = l.k.sets[:1]
	if err := l.apply("sync"); err != nil || restarts != 2 {
		t.Fatal("resolver cache retained after set recreation", err)
	}
	if err := l.apply("sync"); err != nil || restarts != 2 {
		t.Fatal("unnecessary restart", err)
	}
}

func TestRouteLookup(t *testing.T) {
	l := fixture(t)
	if err := l.applyInput("import-lab", []byte(sample)); err != nil {
		t.Fatal(err)
	}
	l.run = func(cmd, in string) (string, error) {
		if strings.HasPrefix(cmd, "ipset list x12e_") {
			return "Members:\n", nil
		}
		if cmd == "ip -4 route get 11.22.33.4 from 192.168.10.2 iif br0" {
			return "11.22.33.4 dev eth0", nil
		}
		return l.execute(cmd, in)
	}
	if report, err := l.lookup("192.168.10.2", "11.22.33.4"); err != nil || report != "rule=range policy=wan fib=eth0" {
		t.Fatal(report, err)
	}
	for _, bad := range []string{"10.0.0.1", "11.22.33.4 mark 3", "foo.example", "11.22.33.0/24"} {
		if _, err := l.lookup("192.168.10.2", bad); err == nil {
			t.Fatal("invalid destination")
		}
	}
}
