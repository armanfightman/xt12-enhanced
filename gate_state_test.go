package main

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const gateStateConfig = `{"version":1,"checkedDNS":true,"groups":[],
 "devices":[{"id":"direct","name":"Lab","addresses":["192.168.10.3"]}],
 "rules":[
  {"id":"allow","priority":10,"enabled":true,"source":"@direct","target":"media.example","via":"wan","fallback":"wan"},
  {"id":"first","priority":20,"enabled":true,"target":"media.example","via":"wgc1","fallback":"block"},
  {"id":"second","priority":30,"enabled":true,"target":"media.example","via":"wgc2","fallback":"block"}
]}`

func TestGateInterruptedRevision(t *testing.T) {
	before := mustPolicy(t, gateStateConfig)
	c := ctx()
	for _, edit := range []struct{ name, old, next string }{
		{"wan-membership", "192.168.10.3", "192.168.10.2"},
		{"vpn-priority", `"priority":20`, `"priority":40`},
		{"display-only", "Lab", "Group"},
	} {
		after := mustPolicy(t, strings.Replace(gateStateConfig, edit.old, edit.next, 1))
		old, next := before.owners(), after.owners()
		if old.Admitted != revision(before) || next.Admitted != revision(after) || old.describes(next) ||
			before.DNS != after.DNS || (before.firewall(c) == after.firewall(c)) != (edit.name == "display-only") {
			t.Fatal("invalid transition fixture")
		}
		// In all three cases the revision is the only distinguishing field
		// in the ownership inventory, even when the allowed egress changes.
		old.Admitted = next.Admitted
		if !old.describes(next) {
			t.Fatal("unexpected object or route change")
		}
		for _, stage := range []string{"before-commit", "after-commit", "full-on-readback"} {
			t.Run(edit.name+"/"+stage, func(t *testing.T) {
				k := kernel()
				n := k.network(t)
				h := Host{home: t.TempDir()}
				rules := filepath.Join(h.home, "rules.json")
				writeFixture(t, rules, string(rawPolicy(before)))
				if err := n.switchTo(before, c); err != nil || n.verify(before, c) != nil || n.verify(after, c) == nil {
					t.Fatal("initial checked policy not bound to its revision", err)
				}
				journal := func() Owners {
					t.Helper()
					a, err := loadOwners(n.journal)
					if err != nil {
						t.Fatal(err)
					}
					return a
				}
				if !journal().describes(before.owners()) {
					t.Fatal("missing initial admission")
				}
				reject := func() {
					t.Helper()
					a := journal()
					if a.Admitted != "" || a.describes(before.owners()) || a.describes(after.owners()) {
						t.Fatal("interrupted update admitted a DNS answer")
					}
				}
				write, dns := n.run, n.dns
				stop := errors.New("stop transition")
				committed, replaced := false, false
				n.prior = &before
				n.run = func(cmd, in string) (string, error) {
					if cmd == "iptables-restore --noflush" {
						reject()
						replaced = true
					}
					if committed && cmd == "ipset list -terse" {
						reject()
						if stage == "full-on-readback" {
							s, err := write(cmd, in)
							return strings.ReplaceAll(s, "Number of entries: 0", "Number of entries: 2048"), err
						}
						return "", stop
					}
					return write(cmd, in)
				}
				n.dns = func(d string, refresh bool) error {
					reject()
					if d != k.dns || journal().Fingerprint != chainProof(after.firewall(c)) ||
						chainProof(k.table) != journal().Fingerprint {
						t.Fatal("candidate should already be live with unchanged DNS")
					}
					if stage == "before-commit" {
						return stop
					}
					return dns(d, refresh)
				}
				n.commit = func(string) error {
					reject()
					if err := atomicWrite(rules, rawPolicy(after), 0600); err != nil {
						return err
					}
					committed = true
					return nil
				}
				want := stop
				if stage == "full-on-readback" {
					want = errSetFull
				}
				if err := n.switchTo(after, c); !errors.Is(err, want) ||
					committed != (stage != "before-commit") || replaced != (edit.name != "display-only") {
					t.Fatal("missed interruption point", err)
				}
				reject()
				// A fresh sync follows the durable file, whichever side of
				// the commit was reached. Only a complete readback re-arms DNS.
				n.run, n.dns, n.commit, n.prior = write, dns, nil, nil
				if n.verify(before, c) == nil || n.verify(after, c) == nil {
					t.Fatal("accepted a journal without admission")
				}
				current, err := h.stored("rules.json")
				if err != nil {
					t.Fatal(err)
				}
				stale := after
				if committed {
					stale = before
				}
				if err := n.switchTo(current, c); err != nil || n.verify(current, c) != nil ||
					n.verify(stale, c) == nil || !journal().describes(current.owners()) {
					t.Fatal("did not recover the durable revision", err)
				}
			})
		}
	}
}

const gateStateBase = "no-resolv\nserver=127.0.0.1#11554\nbind-interfaces\nlisten-address=192.168.10.1\nhost-record=printer.lan,192.168.10.9\n"

func TestGateIncompatibleBaseBeforeWrites(t *testing.T) {
	l := fixture(t)
	if err := l.applyInput("import-lab", []byte(sample)); err != nil {
		t.Fatal(err)
	}
	rev, writes, table := l.status().Revision, l.k.writes, l.k.table
	for _, bad := range []string{"cache-size=50", "server=127.0.0.1#11555", "host-record=media.example,192.168.10.9"} {
		base := gateStateBase + bad + "\n" + dnsBlock(mustPolicy(t, sample).DNS)
		writeFixture(t, l.dnsFile, base)
		if err := l.applyInput("import-lab", []byte(gateStateConfig)); err == nil || err.Error() != "dns_conflict" {
			t.Fatal("expected an incompatible DNS profile", err)
		}
		b, err := os.ReadFile(l.dnsFile)
		if err != nil || string(b) != base || l.k.writes != writes || l.k.table != table || l.status().Revision != rev {
			t.Fatal("incompatible checked policy changed the active system")
		}
	}
}

func TestGateColdPostconf(t *testing.T) {
	l := fixture(t)
	const want = "no-hosts\ncache-size=0\nserver=/media.example/127.0.0.1#955\n"
	check := func(config, block string) {
		t.Helper()
		writeFixture(t, filepath.Join(l.home, "rules.json"), config)
		writeFixture(t, l.dnsFile, gateStateBase)
		for range 2 {
			if err := l.postconf(l.dnsFile); err != nil {
				t.Fatal(err)
			}
		}
		b, err := os.ReadFile(l.dnsFile)
		expected := gateStateBase
		if block != "" {
			expected += "\n" + dnsBlock(block)
		}
		if err != nil || string(b) != expected || l.k.writes != 0 {
			t.Fatal("wrong cold forwarding or modified base")
		}
		for _, name := range []string{"domains", "owners", gateFile} {
			if _, err := os.Lstat(filepath.Join(l.ram, name)); !os.IsNotExist(err) {
				t.Fatal("postconf acquired service state")
			}
		}
	}
	check(gateStateConfig, want)
	check(sample, "")
	writeFixture(t, filepath.Join(l.home, "disabled"), owner)
	check(gateStateConfig, "")
}

func TestGateParkedDNS(t *testing.T) {
	raw := strings.Replace(sample, `"version":1`, `"version":1,"checkedDNS":true`, 1)
	before := mustPolicy(t, raw)
	after := mustPolicy(t, strings.Replace(raw, `"cdn.example"`, `"cdn.example","new.example"`, 1))
	old, current := before.Matches[1], after.Matches[1]
	parked := []string{old.Set}
	for _, n := range []Network{{prior: &before}, {backup: func() (Policy, error) { return before, nil }}} {
		bindings, err := n.rawBindings(after, parked)
		if err != nil {
			t.Fatal(err)
		}
		forward, err := n.dnsBindings(after, parked)
		if err != nil || !validForward(forward) || strings.Contains(forward, "ipset=") ||
			strings.Count(forward, "server=/cdn.example/") != 1 {
			t.Fatal("parked and active suffixes need one forwarding rule", err)
		}
		ip := netip.MustParseAddr("11.22.44.57")
		plan := gatePlan{}
		if !plan.add(gateIndex(bindings), "a.cdn.example", []proofRecord{{ip, 120}}) ||
			len(plan) != 3 || !plan[old.Set][ip] || !plan[current.Set][ip] ||
			!plan[current.history()][ip] || plan[old.history()][ip] {
			t.Fatal("lost rollback cache or refreshed a retired denial")
		}
		if _, e := n.dnsBindings(after, []string{current.Set}); e == nil {
			t.Fatal("accepted a rollback selector absent from the previous configuration")
		}
	}
}
