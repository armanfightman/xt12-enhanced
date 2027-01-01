package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

type lab struct {
	Host
	custom string
	k      *fakeKernel
	nvram  map[string]string
	main   string
}

func fixture(t *testing.T) *lab {
	t.Helper()
	l := &lab{k: kernel(), nvram: map[string]string{
		"productid": "XT12", "sw_mode": "1", "x_Setting": "1", "rc_support": "am_addons", "jffs2_scripts": "1", "firmver": "3.0.0.6", "buildno": "102.10", "extendno": "0",
		"lan_ifname": "br0", "ipv6_service": "disabled", "qos_enable": "0", "wans_dualwan": "wan none", "wans_mode": "fo",
		"wgc1_enable": "1", "wgc1_aips": "0.0.0.0/0", "wgc1_nat": "1", "wgc2_aips": "0.0.0.0/0", "wgc2_nat": "1",
	}, main: "default via 192.168.11.1 dev eth0\n192.168.10.0/24 dev br0 proto kernel scope link"}
	cfg := t.TempDir()
	l.Host = Host{t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir(), filepath.Join(cfg, "dns.conf"), filepath.Join(cfg, "director"), filepath.Join(cfg, "dns.pid"), l.execute}
	writeFixture(t, l.dnsFile, "domain-needed\n")
	writeFixture(t, l.dnsPIDFile, "88\n")
	l.custom = filepath.Join(cfg, "custom")
	if err := l.webMode(true); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(l.home, "rules.json"), emptyJSON)
	return l
}
func writeFixture(t *testing.T, path, s string) {
	t.Helper()
	if e := os.WriteFile(path, []byte(s), 0600); e != nil {
		t.Fatal(e)
	}
}
func (l *lab) execute(line, input string) (string, error) {
	if k, ok := strings.CutPrefix(line, "nvram get "); ok {
		return l.nvram[k], nil
	}
	switch line {
	case "ip -6 -o addr show dev br0 scope global", "ip -6 route show table all default":
		return "", nil
	case "ip -4 route show table main":
		return l.main, nil
	case "ip -4 -o addr show":
		return "2: wgc1 inet 10.78.1.1/32 scope global wgc1\n3: wgc2 inet 10.78.2.1/32 scope global wgc2", nil
	case "ip -4 -o addr show dev br0 scope global":
		return "1: br0 inet 192.168.10.1/24 scope global br0", nil
	case "ip -4 route show table wgc1":
		return "0.0.0.0/1 dev wgc1\n128.0.0.0/1 dev wgc1", nil
	case "wg show wgc1 latest-handshakes":
		return "", nil
	case "dnsmasq --version":
		return "features: ipset dnssec", nil
	case "dnsmasq --test --conf-file=-":
		if !strings.Contains(input, beginDNS) {
			return "", errors.New("dns_test")
		}
		return "", nil
	case "pidof dnsmasq":
		pid, e := os.ReadFile(l.dnsPIDFile)
		return strings.TrimSpace(string(pid)) + " 77", e
	case "service restart_dnsmasq":
		if l.k.fail == "dns" {
			l.k.fail = ""
			return "", errors.New("dns")
		}
		if e := os.WriteFile(l.dnsFile, []byte("domain-needed\n"), 0600); e != nil {
			return "", e
		}
		v, _ := os.ReadFile(l.dnsPIDFile)
		pid, _ := strconv.Atoi(strings.TrimSpace(string(v)))
		if err := l.postconf(l.dnsFile); err != nil {
			return "", err
		}
		return "", os.WriteFile(l.dnsPIDFile, []byte(strconv.Itoa(pid+1)), 0600)
	}
	return l.k.run(line, input)
}
func (l *lab) message(action, body string) webCall {
	s := l.status()
	return webCall{action, s.Token, strconv.Quote(s.Revision), strings.Repeat("a", 32), len(body)}
}
func (l *lab) send(action, body string) error { return l.submit(l.message(action, body), []byte(body)) }
func TestControl(t *testing.T) {
	l := fixture(t)
	if e := l.compatible(); e != nil {
		t.Fatal(e)
	}
	if e := l.apply("sync"); e != nil {
		t.Fatal(e)
	}
	q := l.message("save", sample)
	nonce := q.token
	if e := l.submit(q, []byte(sample)); e != nil {
		t.Fatal(e)
	}
	s := l.status()
	if s.Receipt != strings.Repeat("a", 32) || s.Error != "" || s.Token == nonce || len(s.Config.Rules) != 4 || !s.Links["wgc1"].Ready {
		t.Fatal(s)
	}
	if e := l.submit(q, []byte(sample)); e == nil || e.Error() != "stale" {
		t.Fatal("replay", e)
	}
	if e := l.postconf(l.dnsFile); e != nil {
		t.Fatal(e)
	}
	b, _ := os.ReadFile(l.dnsFile)
	if strings.Count(string(b), beginDNS) != 1 {
		t.Fatal("double dns")
	}
	prev := s.Revision
	old := slices.Clone(l.k.sets)
	if err := l.apply("check"); err != nil {
		t.Fatal(err)
	}
	l.k.fail = "dns"
	updated := strings.Replace(sample, `"cdn.example"`, `"cdn.example","new.example"`, 1)
	if e := l.send("save", updated); e == nil || e.Error() != "dns_restart" {
		t.Fatal(e)
	}
	if l.status().Revision != prev || !slices.Equal(l.k.sets, old) {
		t.Fatal("lost original config or sets")
	}
	if backup, e := l.stored("previous.json"); e != nil || len(backup.Config.Rules) != 0 {
		t.Fatal("failed update changed backup")
	}
	if err := l.apply("check"); err != nil {
		t.Fatal(err)
	}
	if e := l.send("save", emptyJSON); e != nil {
		t.Fatal(e)
	}
	if e := l.apply("rollback"); e != nil {
		t.Fatal(e)
	}
	if l.status().Revision != prev {
		t.Fatal("rollback")
	}
	if e := l.removePolicy(); e != nil {
		t.Fatal(e)
	}
	b, _ = os.ReadFile(l.dnsFile)
	if string(b) != "domain-needed\n" || len(l.k.rules) != 0 || len(l.k.sets) != 1 {
		t.Fatal("cleanup")
	}
}
func TestPreflight(t *testing.T) {
	l := fixture(t)
	p := mustPolicy(t, sample)
	for k, v := range map[string]string{"productid": "ET12", "sw_mode": "3", "x_Setting": "0", "re_mode": "1", "rc_support": "other", "jffs2_scripts": "0", "extendno": "9"} {
		orig := l.nvram[k]
		l.nvram[k] = v
		if l.compatible() == nil {
			t.Error(k)
		}
		l.nvram[k] = orig
	}
	for k, v := range map[string]string{"lan_ifname": "br1", "ipv6_service": "dhcp6", "qos_enable": "1", "wans_mode": "lb", "vpndirector_rulelist": "occupied", "wgc1_nat": "0", "wgc2_aips": "10.0.0.0/8"} {
		orig := l.nvram[k]
		l.nvram[k] = v
		if _, e := l.inspect(p, l.links()); e == nil {
			t.Error(k)
		}
		l.nvram[k] = orig
	}
	for _, line := range []string{"", "default dev wgc1", "default dev eth0\n11.22.33.0/24 via 10.1.1.1 dev eth0", "default dev eth0\n128.0.0.0/1 dev wgc1"} {
		l.main = line
		if _, e := l.inspect(p, l.links()); e == nil {
			t.Error(line)
		}
	}
	writeFixture(t, l.custom, "other preserved data\n")
	if e := l.apply("sync"); e != nil || !l.status().Write {
		t.Fatal("foreign settings")
	}
	if l.postconf(l.custom) == nil {
		t.Fatal("dns path")
	}
	if _, _, e := dnsContents([]byte(beginDNS)); e == nil {
		t.Fatal("orphaned block")
	}
}
func TestGroupChanges(t *testing.T) {
	k := kernel()
	n := k.network(t)
	p := mustPolicy(t, sample)
	if e := n.switchTo(p, ctx()); e != nil {
		t.Fatal(e)
	}
	q := mustPolicy(t, strings.Replace(sample, "cdn.example", "mail.example", 1))
	if p.Matches[0].Set != q.Matches[0].Set {
		t.Fatal("unstable set")
	}
	if e := n.switchTo(q, ctx()); e != nil {
		t.Fatal(e)
	}
	if !slices.Contains(k.sets, p.Matches[0].Set) {
		t.Fatal("lost unchanged name")
	}
	k.rules[13008] = "13008: from all lookup main"
	if e := n.switchTo(Policy{}, ctx()); e == nil || e.Error() != "unowned_network" || len(k.rules) != 1 || k.rules[13008] == "" {
		t.Fatal("foreign cleanup", e)
	}
	delete(k.rules, 13008)
	if err := n.switchTo(Policy{}, ctx()); err != nil {
		t.Fatal(err)
	}
}
func TestMaskConflict(t *testing.T) {
	if !mangleConflict("--set-xmark", "0xa000/0x0") || mangleConflict("--nfmask", "0x7") || !mangleConflict("--ctmask", "0xffff") {
		t.Fatal("mask")
	}
	for _, line := range []string{"500: from all iif br0 lookup wgc2", "12220: from all prohibit", "300: from all lookup main"} {
		if (&Inventory{}).checkRules(line, Owners{}, true) == nil {
			t.Error(line)
		}
	}
}
