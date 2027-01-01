package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func probePeer(i int) string {
	return base64.StdEncoding.EncodeToString([]byte(strings.Repeat(fmt.Sprint(i), 32)))
}

func TestDeliveryThresholds(t *testing.T) {
	var p observation
	for i, test := range []struct {
		ok    bool
		state string
	}{
		{true, "pending"}, {true, "up"}, {false, "up"}, {false, "up"}, {true, "up"}, {true, "up"},
		{false, "up"}, {false, "up"}, {false, "down"}, {true, "down"}, {false, "down"}, {true, "down"}, {true, "up"},
	} {
		p = p.result(test.ok)
		if !p.valid() || p.state() != test.state {
			t.Fatal(i, p.state())
		}
	}
}

func TestDeliverySelection(t *testing.T) {
	p := mustPolicy(t, namedPolicy)
	r := p.Matches[0]
	c := ctx()
	for _, state := range []string{"", "up", "pending", "down"} {
		for _, ready := range []bool{false, true} {
			for _, recent := range []bool{false, true} {
				c.Links[r.Via] = Link{Configured: true, Ready: true, Recent: true, Probe: "down"}
				c.Links[r.Backup] = Link{Configured: true, Ready: ready, Recent: recent, Probe: state}
				want := r.Via
				if state == "up" && ready && recent {
					want = r.Backup
				}
				if r.via(c) != want || !strings.Contains(p.firewall(c), "! -o "+want+" -m set") {
					t.Fatal("unconfirmed backup selected", state, ready, recent)
				}
				direct := r
				direct.Backup = ""
				direct.Fallback = "wan"
				if direct.via(c) != r.Via {
					t.Fatal("timeout enabled WAN")
				}
			}
		}
	}
}
func TestProbeInputs(t *testing.T) {
	for _, bad := range []string{"", "11.1.1.1:80", "host.example:80 11.1.1.2:443", "127.0.0.1:80 11.1.1.2:443",
		"11.1.1.1:0 11.1.1.2:80", "11.1.1.1:80 11.1.1.1:443", "11.1.1.1:80 11.1.1.2:80 test",
		"[::ffff:11.1.1.1]:80 11.1.1.2:80", "192.168.1.2:80 11.1.1.2:80", "11.1.1.1:80 11.1.1.2:80;"} {
		if _, e := targets(bad); e == nil {
			t.Fatal("invalid probe")
		}
	}
}
func TestGrantScopeAndRecovery(t *testing.T) {
	l := fixture(t)
	l.nvram["wgc2_enable"] = "1"
	l.run = func(cmd, in string) (string, error) {
		switch cmd {
		case "wg show all endpoints":
			return "wgc1\t" + probePeer(1) + "\t10.77.1.2:45670\nwgc2\t" + probePeer(2) + "\t10.77.2.2:45670", nil
		case "wg show all latest-handshakes":
			return "", nil
		case "ip -4 route show table wgc2":
			return "0.0.0.0/1 dev wgc2\n128.0.0.0/1 dev wgc2", nil
		}
		return l.execute(cmd, in)
	}
	p := mustPolicy(t, namedPolicy)
	addr, _ := targets("11.1.1.1:80 11.1.1.2:443")
	now, _ := uptime()
	m := monitor{Revision: revision(p), Targets: addr, Last: now, Slots: p.monitored()}
	for dev, path := range l.probePaths(m.Slots) {
		m.Slots[dev] = observation{Peer: path.peer, Path: path.path, Good: 2, Decision: "up"}
	}
	path := filepath.Join(l.ram, monitorFile)
	// On development hosts no probe may reach a network. The platform stub
	// forces a send failure after the grant is staged.
	if err := l.applyInput("import-lab", []byte(namedPolicy)); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "arm64" {
		if err := l.setMonitor([]byte("11.1.1.1:80 11.1.1.2:443")); err == nil {
			t.Fatal("failed enable reported success")
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("failed enable kept grant")
		}
	}

	check := func(expected string) {
		t.Helper()
		if e := m.save(l.Host); e != nil {
			t.Fatal(e)
		}
		links := l.links()
		if e := l.probes(p, links, false); e != nil || links["wgc1"].Probe != expected {
			t.Fatal(e, links["wgc1"])
		}
	}
	check("up")
	healthy := m.Slots["wgc1"]
	for _, corrupt := range []observation{
		{Miss: 3, Decision: "up"}, {Good: 2, Decision: "down"}, {Decision: "up"},
		{Good: 2}, {Miss: 3}, {Good: 1, Miss: 1}, {Miss: 1, Decision: "other"},
	} {
		corrupt.Peer = healthy.Peer
		m.Slots["wgc1"] = corrupt
		if err := m.save(l.Host); err != nil {
			t.Fatal(err)
		}
		if err := l.probes(p, l.links(), false); err == nil || err.Error() != "probe_state" {
			t.Fatal("accepted impossible evidence", err)
		}
	}
	m.Slots["wgc1"] = healthy
	check("up")
	links := l.links()
	links["wgc1"] = Link{}
	if e := l.probes(p, links, true); e != nil {
		t.Fatal(e)
	}
	links = l.links()
	if e := l.probes(p, links, false); e != nil || links["wgc1"].Probe != "pending" {
		t.Fatal("coalesced loss reused stale probe evidence", e)
	}
	m.Last = now - probeExpiry - 1
	check("pending")
	m.Last = now
	m.Slots["wgc1"] = observation{Peer: strings.Repeat("a", 64), Good: 2, Decision: "up"}
	check("pending")
	m.Revision = "not-current"
	check("")
	// A bad RAM record cannot suppress protective reconciliation, even
	// when the owned chains have to be created again.
	writeFixture(t, filepath.Join(l.home, "rules.json"), namedPolicy)
	writeFixture(t, path, "{")
	l.k.table = ""
	if e := l.apply("sync"); e == nil || l.status().Verified || !strings.Contains(l.k.table, "! -o wgc1 -m set") {
		t.Fatal("unsafe damaged grant", e)
	}
	if e := l.setMonitor([]byte("off")); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Lstat(path); !os.IsNotExist(e) {
		t.Fatal("monitor survived off")
	}
	check("")
	if e := l.apply("disable"); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Lstat(path); !os.IsNotExist(e) {
		t.Fatal("monitor survived disable")
	}
}

func TestMonitorSessionRevocation(t *testing.T) {
	l := fixture(t)
	p := mustPolicy(t, namedPolicy)
	writeFixture(t, filepath.Join(l.home, "rules.json"), namedPolicy)
	a := strings.Repeat("a", 32)
	b := strings.Repeat("b", 32)
	m := monitor{Revision: revision(p), Session: a}
	if err := m.save(l.Host); err != nil {
		t.Fatal(err)
	}
	if err := l.requireMonitor(a); err != nil {
		t.Fatal(err)
	}
	// Identical targets and policy in a later grant must not revive the old
	// runner, including if revoke and re-grant occur between two ticks.
	m.Session = b
	if err := m.save(l.Host); err != nil {
		t.Fatal(err)
	}
	if err := l.requireMonitor(a); !errors.Is(err, errMonitorRevoked) {
		t.Fatal("old session survived replacement", err)
	}
	if err := l.requireMonitor(b); err != nil {
		t.Fatal(err)
	}
	m.Revision = "other"
	if err := m.save(l.Host); err != nil {
		t.Fatal(err)
	}
	if err := l.requireMonitor(b); !errors.Is(err, errMonitorRevoked) {
		t.Fatal("old policy survived", err)
	}
	m.Revision = revision(p)
	if err := m.save(l.Host); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(l.home, "disabled"), owner)
	if err := l.requireMonitor(b); !errors.Is(err, errMonitorRevoked) {
		t.Fatal("disabled policy still monitored", err)
	}
	if err := os.Remove(filepath.Join(l.home, "disabled")); err != nil {
		t.Fatal(err)
	}
	// Legacy RAM state remains usable by ordinary sync, but never authorizes
	// the new continuous runner without a fresh explicit grant.
	m.Session = ""
	if err := m.save(l.Host); err != nil {
		t.Fatal(err)
	}
	if _, err := l.monitorRecord(""); err == nil {
		t.Fatal("legacy state authorized runner")
	}
	if err := deleteKnown(l.ram, monitorFile); err != nil {
		t.Fatal(err)
	}
	if err := l.requireMonitor(b); !errors.Is(err, errMonitorRevoked) {
		t.Fatal("deleted grant still valid", err)
	}
}

// A synthetic five-slot inventory. Only the test dialer below may run, on
// every host including ARM64. No OS network or DNS is involved.
const fiveSlotPolicy = `{"version":1,"groups":[],"rules":[
{"id":"one","priority":1,"target":"11.22.44.55","enabled":true,"via":"wgc1","backup":"wgc5","fallback":"block"},
{"id":"two","priority":2,"target":"11.22.44.56","enabled":true,"via":"wgc2","backup":"wgc5","fallback":"block"},
{"id":"three","priority":3,"target":"11.22.44.57","enabled":true,"via":"wgc3","backup":"wgc5","fallback":"block"},
{"id":"four","priority":4,"target":"11.22.44.60","enabled":true,"via":"wgc4","backup":"wgc5","fallback":"block"}]}`

func fiveSlotFixture(t *testing.T) (*lab, Policy, monitor) {
	t.Helper()
	l := fixture(t)
	var ips, endpoints, handshakes, routes string
	for i := 1; i <= 5; i++ {
		dev := fmt.Sprintf("wgc%d", i)
		l.nvram[dev+"_enable"], l.nvram[dev+"_aips"], l.nvram[dev+"_nat"] = "1", "0.0.0.0/0", "1"
		ips += fmt.Sprintf("%d: %s inet 10.78.%d.1/32 scope global %s\n", i+2, dev, i, dev)
		endpoints += fmt.Sprintf("%s\t%s\t10.77.%d.2:45670\n", dev, probePeer(i), i)
		handshakes += fmt.Sprintf("%s\t%s\t%d\n", dev, probePeer(i), time.Now().Unix())
		routes += fmt.Sprintf("0.0.0.0/1 dev %[1]s table %[1]s\n128.0.0.0/1 dev %[1]s table %[1]s\n", dev)
	}
	l.run = func(cmd, in string) (string, error) {
		switch cmd {
		case "ip -4 -o addr show":
			return ips + "8: eth0 inet 10.77.0.1/24 scope global eth0", nil
		case "wg show all endpoints":
			return endpoints, nil
		case "wg show all latest-handshakes":
			return handshakes, nil
		case "ip -4 route show table all":
			return routes, nil
		}
		if dev, ok := strings.CutPrefix(cmd, "ip -4 route show table "); ok && tunnel.MatchString(dev) {
			return "0.0.0.0/1 dev " + dev + "\n128.0.0.0/1 dev " + dev, nil
		}
		return l.execute(cmd, in)
	}
	p := mustPolicy(t, fiveSlotPolicy)
	addr, _ := targets("11.22.44.58:80 11.22.44.59:80")
	m := monitor{Revision: revision(p), Session: strings.Repeat("a", 32), Targets: addr, Last: 100, Slots: p.monitored()}
	identities := l.probePaths(m.Slots)
	for dev := range m.Slots {
		path := identities[dev]
		if path.peer == "" || path.path == "" {
			t.Fatal("missing probe identity")
		}
		m.Slots[dev] = observation{Peer: path.peer, Path: path.path, Good: 2, Decision: "up"}
	}
	if err := m.save(l.Host); err != nil {
		t.Fatal(err)
	}
	return l, p, m
}

func TestFiveSlotLinkInventory(t *testing.T) {
	l, _, _ := fiveSlotFixture(t)
	run := l.run
	var calls int
	l.run = func(cmd, in string) (string, error) {
		calls++
		return run(cmd, in)
	}
	for _, link := range l.links() {
		if !link.Ready || !link.Recent {
			t.Fatal("incomplete aggregate inventory")
		}
	}
	if calls != 7 {
		t.Fatal("unexpected command count", calls)
	}
	for _, tc := range []struct {
		name, substitute string
	}{
		{"wrong table", "128.0.0.0/1 dev wgc5 table wgc4"},
		{"wrong device", "128.0.0.0/1 dev wgc4 table wgc5"},
		{"ambiguous table", "128.0.0.0/1 dev wgc5 table wgc5 table wgc4"},
		{"main table", "128.0.0.0/1 dev wgc5"},
		{"link down", "128.0.0.0/1 dev wgc5 table wgc5 linkdown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fallback := 0
			l.run = func(cmd, in string) (string, error) {
				row, err := run(cmd, in)
				switch cmd {
				case "ip -4 route show table all":
					row = strings.ReplaceAll(row, "128.0.0.0/1 dev wgc5 table wgc5", tc.substitute)
				case "ip -4 route show table wgc5":
					fallback++
					return "0.0.0.0/1 dev wgc5", nil
				case "wg show all latest-handshakes":
					row = strings.ReplaceAll(row, "wgc5\t", "other\t")
				}
				return row, err
			}
			links := l.links()
			if links["wgc5"].Ready || links["wgc5"].Recent || !links["wgc4"].Ready || !links["wgc4"].Recent || fallback != 1 {
				t.Fatal("wrong aggregate selection", fallback)
			}
		})
	}
	l.run = func(cmd, in string) (string, error) {
		switch cmd {
		case "ip -4 route show table all", "wg show all latest-handshakes":
			return "", errors.New("aggregate_unavailable")
		case "wg show wgc5 latest-handshakes":
			return fmt.Sprintf("%s\t%d", probePeer(5), time.Now().Unix()), nil
		}
		return run(cmd, in)
	}
	if link := l.links()["wgc5"]; !link.Ready || !link.Recent {
		t.Fatal("failed individual fallback")
	}
}

func TestStandbyNeedsOneUnambiguousHandshake(t *testing.T) {
	for _, all := range []bool{false, true} {
		l, _, _ := fiveSlotFixture(t)
		prefix, command := "wgc5\t", "wg show all latest-handshakes"
		if !all {
			for i := 1; i < 5; i++ {
				l.nvram[fmt.Sprintf("wgc%d_enable", i)] = "0"
			}
			prefix, command = "", "wg show wgc5 latest-handshakes"
		}
		run := l.run
		fresh := fmt.Sprintf("%s%s\t%d", prefix, probePeer(5), time.Now().Unix())
		stale := prefix + probePeer(6) + "\t0"
		for _, rows := range []string{fresh, stale, fresh + "\n" + stale, stale + "\n" + fresh, strings.Replace(fresh, probePeer(5), "bad", 1)} {
			l.run = func(cmd, in string) (string, error) {
				if cmd == command {
					return rows, nil
				}
				return run(cmd, in)
			}
			if l.links()["wgc5"].Recent != (rows == fresh) {
				t.Fatal("ambiguous or missing handshake", all)
			}
		}
	}
}

func TestFiveSlotMonitor(t *testing.T) {
	l, p, m := fiveSlotFixture(t)
	now := m.Last
	var first, second atomic.Int32
	clock := func() (int64, error) { return now, nil }
	run := func(sample, recover bool, want string) {
		t.Helper()
		links := l.links()
		preflight, err := l.collectProbes(p, links, sample, func(dev string, dst netip.AddrPort) (bool, error) {
			if dst == m.Targets[0] {
				first.Add(1)
				return recover || dev == "wgc5", nil
			}
			second.Add(1)
			if dst != m.Targets[1] || dev == "wgc5" || recover {
				return false, errors.New("unnecessary_retry")
			}
			return false, nil
		}, clock)
		if err != nil {
			t.Fatal(err)
		}
		if !sample && preflight.Links != nil || preflight.Links != nil && preflight.Links["wgc1"].Probe != want {
			t.Fatal("invalid preflight reuse")
		}
		for _, match := range p.Matches {
			if links[match.Via].Probe != want || links["wgc5"].Probe != "up" || !links["wgc5"].Recent {
				t.Fatal("unexpected observation", match.Via, want)
			}
			selected := match.Via
			if want == "down" {
				selected = "wgc5"
			}
			if match.via(Context{Links: links}) != selected {
				t.Fatal("wrong selection", match.Via)
			}
		}
	}
	now += probeInterval
	run(false, false, "up")
	run(true, false, "up")
	run(true, false, "up")
	now += probeInterval
	run(true, false, "up")
	now += probeInterval
	run(true, false, "down")
	now += probeInterval
	run(true, true, "down")
	now += probeInterval
	run(true, true, "up")
	if first.Load() != 25 || second.Load() != 12 {
		t.Fatal("unexpected attempt counts", first.Load(), second.Load())
	}
}

func TestProbeBatchDrainsWorkersOnError(t *testing.T) {
	entered := make(chan string, 5)
	release := make(chan struct{})
	defer close(release)
	done := make(chan error, 1)
	var exited atomic.Int32
	failure := errors.New("probe_socket")
	go func() {
		_, err := probeBatch([]string{"wgc1", "wgc2", "wgc3", "wgc4", "wgc5"}, netip.AddrPort{}, func(dev string, _ netip.AddrPort) (bool, error) {
			entered <- dev
			defer exited.Add(1)
			if dev == "wgc5" {
				return false, failure
			}
			<-release
			return true, nil
		})
		done <- err
	}()
	deadline := time.After(5 * time.Second)
	for range 5 {
		select {
		case <-entered:
		case <-done:
			t.Fatal("returned before workers finished")
		case <-deadline:
			t.Fatal("not all five connects overlap")
		}
	}
	for range 4 {
		select {
		case release <- struct{}{}:
		case <-done:
			t.Fatal("ignored outstanding workers")
		case <-deadline:
			t.Fatal("connect did not finish")
		}
	}
	select {
	case err := <-done:
		if !errors.Is(err, failure) || exited.Load() != 5 {
			t.Fatal("error not propagated after full join")
		}
	case <-deadline:
		t.Fatal("batch did not return")
	}
}

func TestProbeInventoryChanges(t *testing.T) {
	for _, tc := range []struct {
		name, cmd, before, after string
		changeAt, attempts       int32
	}{
		{"wrong peer before dial", "wg show all endpoints", probePeer(5), probePeer(6), 0, 0},
		{"ambiguous peer", "wg show all endpoints", "wgc5\t", "wgc5\tbad\nwgc5\t", 0, 0},
		{"malformed peer", "wg show all endpoints", probePeer(5), strings.Repeat("x", 44), 0, 0},
		{"failure reading peers", "wg show all endpoints", "", "", 0, 0},
		{"peer before retry", "wg show all endpoints", probePeer(5), probePeer(6), 1, 1},
		{"endpoint before retry", "wg show all endpoints", "10.77.5.2", "10.77.5.9", 1, 1},
		{"interface replaced", "ip -4 -o addr show", "7: wgc5", "17: wgc5", 1, 1},
		{"address during retry", "ip -4 -o addr show", "10.78.5.1", "10.78.5.3", 2, 2},
		{"wan moved during retry", "ip -4 -o addr show", "10.77.0.1", "10.77.0.3", 2, 2},
		{"default gateway during retry", "ip -4 route show table main", "192.168.11.1", "192.168.11.2", 2, 2},
		{"default device during retry", "ip -4 route show table main", "eth0", "eth1", 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, p, m := fiveSlotFixture(t)
			now := m.Last + probeInterval
			clock := func() (int64, error) { return now, nil }
			var attempts atomic.Int32
			run := l.run
			l.run = func(cmd, in string) (string, error) {
				row, err := run(cmd, in)
				if cmd != tc.cmd || attempts.Load() < tc.changeAt {
					return row, err
				}
				if tc.before == "" {
					return "", errors.New("exec_wg")
				}
				return strings.ReplaceAll(row, tc.before, tc.after), err
			}
			links := l.links()
			_, err := l.collectProbes(p, links, true, func(dev string, dst netip.AddrPort) (bool, error) {
				if dev == "wgc5" {
					attempts.Add(1)
					return dst == m.Targets[1], nil
				}
				return true, nil
			}, clock)
			if err != nil || attempts.Load() != tc.attempts || links["wgc5"].Probe != "pending" {
				t.Fatal(err, attempts.Load(), links["wgc5"])
			}
			record, err := l.monitorRecord(m.Session)
			slot := record.Slots["wgc5"]
			if err != nil || slot.Peer != m.Slots["wgc5"].Peer || slot.Good != 0 || slot.Miss != 0 {
				t.Fatal("grant changed or sample survived")
			}
			l.run = run
			for _, expected := range []string{"pending", "up"} {
				now += probeInterval
				links = l.links()
				if _, err := l.collectProbes(p, links, true, func(string, netip.AddrPort) (bool, error) { return true, nil }, clock); err != nil || links["wgc5"].Probe != expected {
					t.Fatal("recovery", err, expected)
				}
			}
		})
	}
}

func TestProbeRenumberAndFinalVerification(t *testing.T) {
	l, p, m := fiveSlotFixture(t)
	now := m.Last + probeInterval
	clock := func() (int64, error) { return now, nil }
	run := l.run
	l.run = func(cmd, in string) (string, error) {
		row, err := run(cmd, in)
		if cmd == "ip -4 -o addr show" {
			row = strings.ReplaceAll(row, "10.78.5.1", "10.78.5.3")
		}
		return row, err
	}
	var dials atomic.Int32
	check := func(sample bool, want string) {
		t.Helper()
		links := l.links()
		_, err := l.collectProbes(p, links, sample, func(string, netip.AddrPort) (bool, error) {
			dials.Add(1)
			return true, nil
		}, clock)
		if err != nil || links["wgc5"].Probe != want {
			t.Fatal("unexpected state", err, links["wgc5"])
		}
	}
	check(true, "pending")
	now += probeInterval
	check(true, "up")
	changed := l.run
	l.run = run
	last := now
	now++
	check(false, "pending")
	l.run = changed
	check(false, "pending")
	check(true, "pending")
	record, err := l.monitorRecord(m.Session)
	if err != nil || record.Last != last || record.Slots["wgc5"].Good != 0 || dials.Load() != 10 {
		t.Fatal("final confirmation reused stale evidence or started a new round")
	}
	now += probeInterval
	check(true, "pending")
	now += probeInterval
	check(true, "up")
}

func TestProbePreflightOnlyForUnchangedPlan(t *testing.T) {
	l, p, m := fiveSlotFixture(t)
	if err := deleteKnown(l.ram, monitorFile); err != nil {
		t.Fatal(err)
	}
	if err := l.applyInput("import-lab", rawPolicy(p)); err != nil {
		t.Fatal(err)
	}
	// No eligible peers, so even an ARM64 host cannot attempt a real dial.
	// All five grants still require the normal preflight and verification.
	for dev, o := range m.Slots {
		m.Slots[dev] = observation{Peer: o.Peer}
	}
	m.Last = 0
	run := l.run
	for _, step := range []string{"unchanged", "changed at confirmation", "changed before repair", "repaired"} {
		if err := m.save(l.Host); err != nil {
			t.Fatal(err)
		}
		if step == "changed before repair" {
			l.k.table = ""
		}
		before := l.k.table
		inspections := 0
		changed := strings.HasPrefix(step, "changed")
		l.run = func(cmd, in string) (string, error) {
			switch cmd {
			case "wg show all endpoints":
				return "", nil
			case "nvram get qos_enable":
				inspections++
				if changed && inspections >= 2 {
					return "1", nil
				}
			}
			return run(cmd, in)
		}
		err := l.apply("sync")
		if changed && (err == nil || err.Error() != "qos_dualwan" || l.k.table != before) {
			t.Fatal("profile changed without stopping reconciliation", step, err)
		}
		if !changed && (err != nil || l.k.table == "") {
			t.Fatal(step, err)
		}
		want := 2
		if step == "repaired" {
			want = 3
		}
		if inspections != want {
			t.Fatal("wrong number of profile checks", step, inspections)
		}
	}
}

func TestProbeFailedBatchAndStaleEvidence(t *testing.T) {
	for _, tc := range []struct {
		name       string
		start, end int64
		dialError  bool
		wantError  bool
		wantState  string
	}{
		{"fresh at expiry", 398, 400, false, false, "up"},
		{"expired during connect", 400, 401, false, false, "pending"},
		{"long pause", 401, 402, false, false, "pending"},
		{"clock rewound", 104, 103, false, true, "pending"},
		{"oversized round", 104, 405, false, true, "pending"},
		{"local socket error", 104, 106, true, true, "pending"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, p, m := fiveSlotFixture(t)
			now := tc.start
			clock := func() (int64, error) { return now, nil }
			links := l.links()
			_, err := l.collectProbes(p, links, true, func(dev string, _ netip.AddrPort) (bool, error) {
				if dev == "wgc5" {
					now = tc.end
					if tc.dialError {
						return false, errors.New("probe_socket")
					}
				}
				return true, nil
			}, clock)
			if (err != nil) != tc.wantError {
				t.Fatal(err)
			}
			record, err := l.monitorRecord(m.Session)
			if err != nil {
				t.Fatal(err)
			}
			expectedLast := tc.end
			if tc.wantError {
				expectedLast = m.Last
			}
			if record.Last != expectedLast || record.Targets != m.Targets || record.Revision != m.Revision {
				t.Fatal("wrong completion time or changed grant")
			}
			for dev, o := range record.Slots {
				if o.Peer != m.Slots[dev].Peer || o.state() != tc.wantState {
					t.Fatal("stale or unauthorized state", dev, o.state())
				}
			}
		})
	}
}

func TestMonitorDelay(t *testing.T) {
	for _, tc := range []struct {
		last, now int64
		seconds   time.Duration
		bad       bool
	}{
		{0, 100, 1, false}, {100, 100, 4, false}, {100, 102, 2, false},
		{100, 103, 1, false}, {100, 104, 1, false}, {100, 200, 1, false},
		{-1, 100, 0, true}, {101, 100, 0, true},
	} {
		d, err := monitorDelay(tc.last, tc.now)
		if (err != nil) != tc.bad || d != tc.seconds*time.Second {
			t.Fatal(tc, d, err)
		}
	}
}

func TestMonitorLoopDeliveryAndRecovery(t *testing.T) {
	r := mustPolicy(t, namedPolicy).Matches[0]
	links := ctx().Links
	links[r.Via], links[r.Backup] = Link{Configured: true, Ready: true, Recent: true}, Link{Configured: true, Ready: true, Recent: true}
	primary := observation{Good: 2, Decision: "up"}
	backup := primary
	results := []bool{true, true, false, false, false, true, true}
	want := []string{r.Via, r.Via, r.Via, r.Via, r.Backup, r.Backup, r.Via}
	var now time.Duration
	index := 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	err := monitorLoop(ctx, "grant", func(session string) error {
		if session != "grant" || index >= len(results) {
			t.Fatal("unexpected sample", session, index)
		}
		primary = primary.result(results[index])
		backup = backup.result(true)
		a, b := links[r.Via], links[r.Backup]
		a.Probe, b.Probe = primary.state(), backup.state()
		links[r.Via], links[r.Backup] = a, b
		if got := r.via(Context{Links: links}); got != want[index] {
			t.Fatalf("sample %d at %v selected %s, expected %s", index, now, got, want[index])
		}
		index++
		if index == len(results) {
			cancel()
		}
		return nil
	}, func(string) (time.Duration, error) { return probeInterval * time.Second, nil }, func(_ context.Context, d time.Duration) error {
		now += d
		return nil
	})
	if err != nil || index != len(results) || now != 24*time.Second {
		t.Fatal(index, now, err)
	}
}

func TestMonitorLoopStopsOnRevocationAndErrors(t *testing.T) {
	for _, tc := range []struct {
		name       string
		second     error
		wantError  string
		wantPauses int
	}{
		{"revoked", errMonitorRevoked, "", 1},
		{"sync failed", errors.New("sync_failed"), "sync_failed", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, pauses := 0, 0
			err := monitorLoop(context.Background(), "grant", func(string) error {
				calls++
				if calls == 2 {
					return tc.second
				}
				return nil
			}, func(string) (time.Duration, error) { pauses++; return time.Second, nil }, func(context.Context, time.Duration) error { return nil })
			if calls != 2 || pauses != tc.wantPauses || (tc.wantError == "") != (err == nil) || err != nil && err.Error() != tc.wantError {
				t.Fatal(calls, pauses, err)
			}
		})
	}
	called := false
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := monitorLoop(ctx, "grant", func(string) error { called = true; return nil }, nil, nil); err != nil || called {
		t.Fatal("cancelled loop started a transaction", err)
	}
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"revoked after sync", errMonitorRevoked, ""},
		{"bad snapshot", errors.New("probe_state"), "probe_state"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			err := monitorLoop(context.Background(), "grant", func(string) error { calls++; return nil },
				func(string) (time.Duration, error) { return 0, tc.err },
				func(context.Context, time.Duration) error { t.Fatal("wait after failed snapshot"); return nil })
			if calls != 1 || (tc.want == "") != (err == nil) || err != nil && err.Error() != tc.want {
				t.Fatal(calls, err)
			}
		})
	}
}
