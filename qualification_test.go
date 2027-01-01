package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestForeignRPDB(t *testing.T) {
	for _, rule := range []string{
		"0: from all lookup main", "5: from all goto 32766", "10: from all prohibit",
		"100: not from all iif lo lookup wgc1", "20000: from all lookup wgc2",
		"20110: from all to 11.22.44.57 iif br0 lookup wgc1",
		"25000: from all fwmark 0x1/0x1 lookup wgc3", "32766: from all blackhole",
		"13010: from all iif br+ lookup wgc1",
	} {
		if new(Inventory).checkRules(rule, Owners{}, true) == nil {
			t.Error("accepted", rule)
		}
	}
	for _, rule := range []string{"0: from all lookup local", "20: from all lookup 8437", "20000: from all iif lo lookup main", "32766: from all lookup main", "32767: from all lookup default"} {
		if err := new(Inventory).checkRules(rule, Owners{}, true); err != nil {
			t.Error(rule, err)
		}
	}
}

func TestDetachedEmptyChains(t *testing.T) {
	k := kernel()
	n := k.network(t)
	p := mustPolicy(t, sample)
	if e := n.switchTo(p, ctx()); e != nil {
		t.Fatal(e)
	}
	k.table = "-N X12E_ROUTE\n"
	before := k.writes
	if n.switchTo(p, ctx()) == nil || n.switchTo(Policy{}, ctx()) == nil || k.writes != before {
		t.Fatal("adopted empty namesake")
	}
}
func TestFirstPendingWANOnly(t *testing.T) {
	k := kernel()
	n := k.network(t)
	p := mustPolicy(t, `{"version":1,"groups":[],"rules":[{"id":"direct","priority":1,"enabled":true,"target":"11.22.44.57","via":"wan","fallback":"wan"}]}`)
	if e := n.switchTo(p, ctx()); e != nil {
		t.Fatal(e)
	}
	if e := (Owners{Pending: chainProof(p.firewall(ctx()))}).save(n.journal); e != nil {
		t.Fatal(e)
	}
	if e := n.switchTo(Policy{}, ctx()); e != nil || k.table != "-N unrelated\n" {
		t.Fatal(e)
	}
}
func TestInterruptedGroupMigration(t *testing.T) {
	l := fixture(t)
	if err := l.applyInput("import-lab", []byte(sample)); err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(sample, "cdn.example", "cdn.example\",\"another.example", 1)
	next := mustPolicy(t, changed)
	s := next.Matches[1].Set
	journal := l.network().journal
	a, err := loadOwners(journal)
	if err != nil {
		t.Fatal(err)
	}
	a.Sets = append(a.Sets, s)
	if err = a.save(journal); err != nil {
		t.Fatal(err)
	}
	l.k.sets = append(l.k.sets, s)
	if err = l.applyInput("import-lab", []byte(changed)); err == nil || slices.Contains(l.k.sets, s) {
		t.Fatal("adopted incomplete seed", err)
	}
	if err = l.applyInput("import-lab", []byte(changed)); err != nil || !slices.Contains(l.k.sets, s) {
		t.Fatal("did not rebuild", err)
	}
}

func TestAfterCommitAndPIDDrift(t *testing.T) {
	l := fixture(t)
	if err := l.applyInput("import-lab", []byte(sample)); err != nil {
		t.Fatal(err)
	}
	past := time.Unix(1, 0)
	if e := os.Chtimes(l.dnsPIDFile, past, past); e != nil {
		t.Fatal(e)
	}
	if e := l.apply("check"); e == nil || l.status().Error != "dns_drift" {
		t.Fatal(e)
	}
	if e := l.apply("sync"); e != nil {
		t.Fatal(e)
	}
	changed := strings.Replace(sample, "cdn.example", "other.example", 1)
	l.run = func(cmd, in string) (string, error) {
		if strings.HasPrefix(cmd, "ipset destroy ") {
			l.nvram["ipv6_service"] = "native"
		}
		return l.execute(cmd, in)
	}
	if err := l.applyInput("import-lab", []byte(changed)); err == nil || l.status().Verified || l.status().Revision != revision(mustPolicy(t, changed)) {
		t.Fatal("post-commit drift", err)
	}
}
func TestInterruptedBackupDoesNotPreventGuardRecovery(t *testing.T) {
	l := fixture(t)
	if e := l.applyInput("import-lab", []byte(sample)); e != nil {
		t.Fatal(e)
	}
	b := strings.Replace(sample, "cdn.example", "cdn.example\",\"another.example", 1)
	if e := l.applyInput("import-lab", []byte(b)); e != nil {
		t.Fatal(e)
	}
	n := l.network()
	a, e := loadOwners(n.journal)
	if e != nil || len(a.Parked) != 1 {
		t.Fatal(e)
	}
	// Crash after writing previous=B and activating C, before rules=B
	// has been replaced. The dormant set of A can no longer be decoded.
	writeFixture(t, filepath.Join(l.home, "previous.json"), b)
	c := mustPolicy(t, strings.Replace(b, "wgc1", "wgc2", 1))
	l.k.table = strings.ReplaceAll(l.k.table, "wgc1", "wgc2")
	l.k.table = strings.ReplaceAll(l.k.table, "0xa000", "0xb000")
	a.Fingerprint = chainProof(l.k.table)
	if err := a.save(n.journal); err != nil {
		t.Fatal(err)
	}
	if e := l.apply("sync"); e != nil || !l.status().Verified || !strings.Contains(l.k.table, "! -o wgc1") || l.status().Revision == revision(c) {
		t.Fatal(e)
	}
}

func TestWebActions(t *testing.T) {
	l := fixture(t)
	if e := l.applyInput("import-lab", []byte(sample)); e != nil {
		t.Fatal(e)
	}
	ok := l.status()
	if !ok.Previous || !ok.Verified {
		t.Fatal("previous not available")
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
	route := `{"source":"192.168.10.2","target":"11.22.33.4"}`
	q := l.message("route", route)
	count := l.k.writes
	if err := l.submit(q, []byte(route)); err != nil || l.status().Route != "rule=range policy=wan fib=eth0" || l.k.writes != count || l.status().Revision != ok.Revision {
		t.Fatal(err, l.status().Route)
	}
	if err := l.submit(q, []byte(route)); err == nil {
		t.Fatal("replayed diagnostic")
	}
	for _, bad := range [][2]string{{"rollback", route}, {"route", route + "{}"}, {"boot", "{}"}, {"save", "{}"}, {"route", `{"target":"11.22.33.4"}`}, {"route", `{"source":"a","source":"b","target":"11.22.33.4"}`}} {
		if err := l.apply("check"); err != nil {
			t.Fatal(err)
		}
		if err := l.send(bad[0], bad[1]); err == nil || l.k.writes != count {
			t.Fatal("accepted malformed action", bad)
		}
	}
	if err := l.apply("check"); err != nil {
		t.Fatal(err)
	}
	q = l.message("rollback", "{}")
	if err := l.submit(q, []byte("{}")); err != nil || len(l.status().Config.Rules) != 0 || l.status().Receipt != strings.Repeat("a", 32) {
		t.Fatal(err)
	}
	if err := l.submit(q, []byte("{}")); err == nil {
		t.Fatal("replayed rollback")
	}
}

func TestGroupScale(t *testing.T) {
	var names []string
	for i := 0; i < 512; i++ {
		names = append(names, fmt.Sprintf("s%03d-%s.example", i, strings.Repeat("a", 18)))
	}
	c := Config{Version: 1, Groups: []Group{{ID: "list", Domains: names}}, Rules: []Rule{
		{ID: "first", Priority: 1, Enabled: true, Target: "@list", Via: "wgc1", Fallback: "block"},
		{ID: "second", Priority: 2, Enabled: true, Target: "@list", Via: "wgc2", Fallback: "block"},
	}}
	p, e := compile(c)
	if e != nil || len(p.Sets) != 1 || len(p.Matches) != 2 || strings.Count(p.DNS, "ipset=/") != 512 {
		t.Fatal(e)
	}
	l := fixture(t)
	if e := l.applyInput("import-lab", rawPolicy(p)); e != nil || l.status().Revision != revision(p) {
		t.Fatal("large status", e)
	}
	for _, f := range []string{"rules.json", "previous.json"} {
		if _, err := os.Stat(filepath.Join(l.home, f)); err != nil {
			t.Fatal(err)
		}
	}
	c.Groups[0].Domains = append(names, "extra.example")
	if _, e := compile(c); e == nil {
		t.Fatal("513 accepted")
	}
}

func TestGroupSetAndTimeoutSafety(t *testing.T) {
	n := Network{}
	for _, line := range []string{"add old 11.22.44.57 timeout 4000", "add foreign 11.22.44.57 timeout 120", "add old ::1 timeout 30", "add old 11.22.44.57 timeout 1\ndestroy other"} {
		n.run = func(cmd, in string) (string, error) {
			if cmd != "ipset save old" {
				t.Fatal("restore of untrusted data")
			}
			return line, nil
		}
		if n.seed("old", "new") == nil {
			t.Error("accepted", line)
		}
	}
	n.run = func(cmd, in string) (string, error) {
		if cmd == "ipset save old" {
			return "create old hash:ip\nadd old 11.22.44.57 timeout 33\nadd old 11.22.44.58 timeout 0", nil
		}
		if cmd != "ipset restore" || in != "add new 11.22.44.57 timeout 33\n" {
			t.Fatal(in)
		}
		return "", nil
	}
	if err := n.seed("old", "new"); err != nil {
		t.Fatal(err)
	}
}

func TestConfirmDetectsSystemChange(t *testing.T) {
	l := fixture(t)
	l.run = func(cmd, in string) (string, error) {
		out, e := l.execute(cmd, in)
		if cmd == "service restart_dnsmasq" {
			l.nvram["ipv6_service"] = "native"
		}
		return out, e
	}
	if err := l.applyInput("import-lab", []byte(sample)); err == nil || l.status().Verified {
		t.Fatal("configuration drift verified")
	}
	if p, err := l.stored("rules.json"); err != nil || len(p.Matches) != 0 {
		t.Fatal("incompatible commit")
	}
}

func TestRejectDNSInjection(t *testing.T) {
	l := fixture(t)
	writeFixture(t, filepath.Join(l.ram, "domains"), "ipset=/synthetic.example/x12e_0000000000000001\nconf-file=/tmp/other\n")
	if l.postconf(l.dnsFile) == nil {
		t.Fatal("injected directives")
	}
	if b, e := os.ReadFile(l.dnsFile); e != nil || string(b) != "domain-needed\n" {
		t.Fatal("changed base")
	}
}

func TestImplicitMasks(t *testing.T) {
	for _, args := range []string{"--restore-mark", "--save-mark", "--restore-mark --nfmask 0x7", "--save-mark --ctmask 0x7", "--save-mark --nfmask 0x7 --ctmask 0xf000"} {
		if _, err := (Inventory{table: "-A PREROUTING -j CONNMARK " + args}).chains(false, true); err == nil {
			t.Error("accepted", args)
		}
	}
	if _, err := (Inventory{table: "-A PREROUTING -j CONNMARK --save-mark --nfmask 0x7 --ctmask 0x7"}).chains(false, true); err != nil {
		t.Error(err)
	}
}

func TestOwnershipRace(t *testing.T) {
	for _, command := range []string{"ipset create ", "ip -4 rule add "} {
		k := kernel()
		n := k.network(t)
		p := mustPolicy(t, sample)
		n.run = func(cmd, in string) (string, error) {
			if strings.HasPrefix(cmd, command) {
				if _, err := k.run(cmd, in); err != nil {
					t.Fatal(err)
				}
				return "", errors.New("concurrent creator")
			}
			return k.run(cmd, in)
		}
		if n.switchTo(p, ctx()) == nil {
			t.Fatal("creation failure ignored")
		}
		n.run = k.run
		_ = n.switchTo(Policy{}, ctx())
		if command == "ipset create " && !slices.Contains(k.sets, p.Sets[0]) || command == "ip -4 rule add " && k.rules[13000] == "" {
			t.Error("destroyed unowned", command)
		}
	}
}

func TestInterference(t *testing.T) {
	for _, change := range []string{"-A OUTPUT -j ACCEPT\n", "-A X12E_REPLY -j ACCEPT\n", "-A FORWARD -j ACCEPT\n", "-A X12E_ROUTE -j ACCEPT\n", "-A PREROUTING -j CONNMARK --save-mark\n"} {
		k := kernel()
		n := k.network(t)
		n.run = func(cmd, in string) (string, error) {
			data, err := k.run(cmd, in)
			if cmd == "iptables-restore --noflush" {
				k.table = change + k.table
			}
			return data, err
		}
		if n.switchTo(mustPolicy(t, sample), ctx()) == nil {
			t.Error("verified", change)
		}
	}
}

func TestFirmwareChange(t *testing.T) {
	l := fixture(t)
	l.nvram["buildno"] = "102.99"
	if l.compatible() == nil || l.checkHost(true) != nil {
		t.Error("firmware change blocked cleanup or permitted activation")
	}
}

func TestSpecificWAN(t *testing.T) {
	l := fixture(t)
	p := mustPolicy(t, sample)
	c, e := l.inspect(p, l.links())
	if e != nil {
		t.Fatal(e)
	}
	f := p.firewall(c)
	if !strings.Contains(f, "--set-xmark 0x0/0xf000") || strings.Count(f, "! -o eth0 -j DROP") < 2 {
		t.Error("missing direct or fallback egress guard")
	}
	for _, bad := range []string{"default dev ethBad", "default dev eth0\n8.0.0.0/5 dev wgc1", "default dev eth0\n11.22.0.0/16 dev eth1 proto kernel scope link"} {
		l.main = bad
		if _, err := l.inspect(p, l.links()); err == nil {
			t.Error("untrusted route", bad)
		}
	}
}
