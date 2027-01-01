package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func recallClock(t *testing.T) int64 {
	t.Helper()
	now, err := uptime()
	if err != nil {
		t.Fatal(err)
	}
	return now
}

func recallPolicy(t *testing.T, checked bool, source, target string) Policy {
	t.Helper()
	p, err := compile(Config{Version: 1, CheckedDNS: checked, Groups: []Group{}, Rules: []Rule{
		{ID: "one", Priority: 10, Enabled: true, Source: source, Target: target, Via: "wgc1", Fallback: "block"},
	}})
	if err != nil || len(p.History) != 1 || len(p.Sets) != 1 {
		t.Fatal("invalid recovery fixture", err)
	}
	return p
}

// Model only denial members. No positive entries survive here, so header
// counts alone cannot reveal an accidentally empty history.
func recallNetwork(t *testing.T) (Network, *fakeKernel, map[string]map[netip.Addr]int) {
	t.Helper()
	k := kernel()
	n := k.network(t)
	live := make(map[string]map[netip.Addr]int)
	n.run = func(cmd, input string) (string, error) {
		switch {
		case cmd == "ipset list -terse":
			var b strings.Builder
			for _, name := range k.sets {
				fmt.Fprintf(&b, "Name: %s\nType: hash:ip\nHeader: family inet hashsize 64 %s\nNumber of entries: %d\n",
					name, setOptions(name), len(live[name]))
			}
			return b.String(), nil
		case strings.HasPrefix(cmd, "ipset list x12h_"):
			var b strings.Builder
			b.WriteString("Members:\n")
			for ip, ttl := range live[strings.TrimPrefix(cmd, "ipset list ")] {
				fmt.Fprintf(&b, "%s timeout %d\n", ip, ttl)
			}
			return b.String(), nil
		case cmd == "ipset restore" || cmd == "ipset -exist restore":
			for line := range strings.SplitSeq(strings.TrimSuffix(input, "\n"), "\n") {
				f := strings.Fields(line)
				if len(f) != 5 || f[0] != "add" || !strings.HasPrefix(f[1], "x12h_") || f[3] != "timeout" {
					t.Fatal("recovery attempted a positive or unbounded insertion")
				}
				ttl, err := strconv.Atoi(f[4])
				if err != nil || ttl <= 0 || ttl > 14400 {
					t.Fatal("invalid history timeout")
				}
				if live[f[1]] == nil {
					live[f[1]] = map[netip.Addr]int{}
				}
				live[f[1]][netip.MustParseAddr(f[2])] = ttl
			}
			k.writes++
			return "", nil
		case strings.HasPrefix(cmd, "ipset destroy "):
			delete(live, strings.TrimPrefix(cmd, "ipset destroy "))
		}
		return k.run(cmd, input)
	}
	return n, k, live
}

func TestRecallFormatAndExpiry(t *testing.T) {
	path := filepath.Join(t.TempDir(), recallFile)
	const now = 100000
	if _, err := readRecall(path, now, false); !errors.Is(err, errRecall) {
		t.Fatal("silently initialized an active scope")
	}
	k := holdKey{[8]byte{1}, netip.MustParseAddr("11.22.44.57")}
	if err := (recall{k: now + 5}).save(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) != 20+sha256.Size {
		t.Fatal("unexpected per-member storage", err)
	}
	if r, err := readRecall(path, now+4, false); err != nil || r[k] != now+5 {
		t.Fatal("expiry changed on read", err)
	}
	if r, err := readRecall(path, now+5, false); err != nil || len(r) != 0 {
		t.Fatal("expired member survived", err)
	}
	duplicate := bytes.Repeat(data[:20], 2)
	sum := sha256.Sum256(duplicate)
	mixed := bytes.Clone(duplicate)
	binary.BigEndian.PutUint64(mixed[12:20], now)
	check := sha256.Sum256(mixed)
	damaged := bytes.Clone(data)
	damaged[9] ^= 1
	for _, invalid := range [][]byte{nil, data[:31], data[1:], damaged, append(mixed, check[:]...), append(duplicate, sum[:]...), make([]byte, recallMax*20+33)} {
		if err := os.WriteFile(path, invalid, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readRecall(path, now, true); !errors.Is(err, errRecall) {
			t.Fatal("accepted damaged state on initial entry")
		}
	}
	for _, expires := range []int64{0, -1, now + recallLifetime + 1} {
		if err := (recall{k: expires}).save(path); err != nil {
			t.Fatal(err)
		}
		if _, err := readRecall(path, now, false); !errors.Is(err, errRecall) {
			t.Fatal("accepted an invalid deadline")
		}
	}
}

func TestRecallPrivateLifecycle(t *testing.T) {
	l := installerLab(t)
	if err := l.install([]byte("binary")); err != nil {
		t.Fatal(err)
	}
	n := l.network()
	path := n.receiptPath()
	if filepath.Dir(path) != l.ram {
		t.Fatal("negative memory must stay in the private runtime directory")
	}
	if _, err := readRecall(path, recallClock(t), true); err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("11.22.44.57")
	if err := n.remember(gatePlan{"x12h_0000000000000001": {ip: true}}); err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{l.home, l.web} {
		if _, err := os.Lstat(filepath.Join(root, recallFile)); !os.IsNotExist(err) {
			t.Fatal("unexpected persistent or public recovery file")
		}
	}
	foreign := filepath.Join(l.ram, "unrelated")
	writeFixture(t, foreign, "kept")
	if err := l.uninstall(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("uninstall retained negative memory")
	}
	if b, err := os.ReadFile(foreign); err != nil || string(b) != "kept" {
		t.Fatal("removed unrelated state", err)
	}
}

func fullRecall(now int64) recall {
	r := make(recall)
	for i := range recallMax {
		key := holdKey{[8]byte{byte(i / 4096)}, netip.AddrFrom4([4]byte{12, 34, byte(i >> 8), byte(i)})}
		r[key] = now + 600
	}
	return r
}

func TestRecallCapacityBeforePositive(t *testing.T) {
	p := recallPolicy(t, true, "", "media.example")
	n, _, _ := recallNetwork(t)
	if err := n.switchTo(p, ctx()); err != nil {
		t.Fatal(err)
	}
	a, err := loadOwners(n.journal)
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("11.22.44.55")
	plan := gatePlan{p.Sets[0]: {ip: true}, p.History[0].Set: {ip: true}}
	now := recallClock(t)
	path := n.receiptPath()
	if err := fullRecall(now).save(path); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil || len(before) != 16384*20+sha256.Size {
		t.Fatal("unexpected recovery capacity", err)
	}
	if err := plan.apply(context.Background(), n, a, p); !errors.Is(err, errRecall) {
		t.Fatal("expected recovery capacity refusal", err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("exhaustion discarded existing denials", err)
	}
	if kept, err := readRecall(path, now+600, false); err != nil || len(kept) != 0 {
		t.Fatal("expired capacity not reclaimed", err)
	}
	if err := os.WriteFile(path, []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := plan.apply(context.Background(), n, a, p); !errors.Is(err, errRecall) {
		t.Fatal("expected refusal on unreadable recovery state", err)
	}
}

func TestRecallColdInterruption(t *testing.T) {
	p := recallPolicy(t, true, "", "media.example")
	n, _, _ := recallNetwork(t)
	run := n.run
	replaced := false
	stop := errors.New("stop after firewall replacement")
	n.run = func(cmd, input string) (string, error) {
		if replaced && cmd == "iptables -t mangle -S" {
			return "", stop
		}
		if cmd == "iptables-restore --noflush" {
			replaced = true
		}
		return run(cmd, input)
	}
	if err := n.switchTo(p, ctx()); err == nil || !replaced {
		t.Fatal("missed cold interruption")
	}
	n.run = run
	if err := n.switchTo(p, ctx()); err != nil || n.verify(p, ctx()) != nil {
		t.Fatal("interrupted cold start required manual recovery", err)
	}
	if err := os.Remove(n.receiptPath()); err != nil {
		t.Fatal(err)
	}
	if n.verify(p, ctx()) == nil || !errors.Is(n.switchTo(p, ctx()), errRecall) {
		t.Fatal("lost active receipt treated as a cold start")
	}
	if a, err := loadOwners(n.journal); err != nil || a.Admitted != "" {
		t.Fatal("admission after lost receipt", err)
	}
	if err := n.switchTo(Policy{}, ctx()); err != nil {
		t.Fatal("missing receipt prevented explicit removal", err)
	}
}

func TestRecallRepairAndRetry(t *testing.T) {
	p := recallPolicy(t, true, "", "media.example")
	n, k, live := recallNetwork(t)
	if err := n.switchTo(p, ctx()); err != nil {
		t.Fatal(err)
	}
	h := p.History[0].Set
	ip := netip.MustParseAddr("11.22.44.57")
	plan := gatePlan{h: {ip: true}, p.Sets[0]: {ip: true}}
	now := recallClock(t)
	if err := n.remember(plan); err != nil {
		t.Fatal(err)
	}
	path := n.receiptPath()
	r, err := readRecall(path, recallClock(t), false)
	if err != nil || len(r) != 1 {
		t.Fatal("positive selector entered recovery storage", err)
	}
	var key holdKey
	for key = range r {
		if key.ip != ip || fmt.Sprintf("x12h_%x", key.id) != h || r[key] < now+14300 {
			t.Fatal("incorrect initial denial receipt")
		}
	}
	r[key] = now + recallLifetime - 10
	if err := r.save(path); err != nil || n.remember(plan) != nil {
		t.Fatal("quick repeat failed", err)
	}
	if next, err := readRecall(path, recallClock(t), false); err != nil || next[key] != r[key] {
		t.Fatal("quick repeat refreshed a receipt", err)
	}
	// Both tables lose the address. Header counts alone look healthy.
	if !errors.Is(n.verify(p, ctx()), errRecall) || len(live) != 0 {
		t.Fatal("read-only check accepted or repaired the loss")
	}
	run := n.run
	n.run = func(cmd, input string) (string, error) {
		if cmd == "ipset -exist restore" {
			return "", nil // success without actual insertion
		}
		return run(cmd, input)
	}
	if !errors.Is(n.switchTo(p, ctx()), errRecall) || n.verify(p, ctx()) == nil {
		t.Fatal("acknowledged an incomplete refill")
	}
	if a, err := loadOwners(n.journal); err != nil || a.Admitted != "" {
		t.Fatal("incomplete refill re-armed DNS", err)
	}
	n.run = run
	other := netip.MustParseAddr("11.22.44.59")
	for _, prior := range []int{0, 7, 14400} {
		live[h] = map[netip.Addr]int{other: 900}
		if prior > 0 {
			live[h][ip] = prior
		}
		start := recallClock(t)
		if err := n.switchTo(p, ctx()); err != nil || n.verify(p, ctx()) != nil {
			t.Fatal("refill did not converge", err)
		}
		got := int64(live[h][ip])
		if got < r[key]-recallClock(t) || got > max(int64(prior), r[key]-start) || got < int64(prior) || live[h][other] != 900 {
			t.Fatal("recovery shortened an existing denial or renewed the original deadline")
		}
		writes := k.writes
		if n.switchTo(p, ctx()) != nil || k.writes != writes {
			t.Fatal("matching state should not rewrite a live denial")
		}
	}
	if next, err := readRecall(path, recallClock(t), false); err != nil || next[key] != r[key] {
		t.Fatal("reconciliation extended the receipt", err)
	}
	if err := n.switchTo(Policy{}, ctx()); err != nil || len(live) != 0 {
		t.Fatal("disabling left live classifiers", err)
	}
	if err := n.switchTo(p, ctx()); err != nil || n.verify(p, ctx()) != nil ||
		live[h][ip] <= 0 || live[h][other] != 0 || len(live) != 1 {
		t.Fatal("re-enable did not recover exactly the remembered denial", err)
	}
}

func TestRecallTransitions(t *testing.T) {
	const member = "192.168.10.2"
	const name = "media.example"
	for _, tc := range []struct {
		stage, from, to, target string
		keep                    bool
	}{
		{"from-stock", member, member, name, true},
		{"to-stock-empty", member, "", name, false},
		{"prior-stock-loss", member, "", name, true},
		{"global", member, "", name, true},
		{"device", "", member, "tv.media.example", true},
		{"other-device", member, "192.168.10.3", name, false},
		{"other-suffix", member, member, "other.example", false},
		{"prior-drift", member, "", name, true},
		{"prior-loss", member, "", name, true},
		{"prior-partial", member, "", name, true},
		{"prior-short", member, "", name, true},
		{"migration-loss", member, "", name, true},
		{"migration-full", member, "", name, true},
		{"dns-loss", member, "", name, true},
		{"commit-error", member, "", name, true},
		{"post-commit-loss", member, "", name, true},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			before := recallPolicy(t, tc.stage != "from-stock", tc.from, name)
			after := recallPolicy(t, tc.stage != "to-stock-empty" && tc.stage != "prior-stock-loss", tc.to, tc.target)
			n, k, live := recallNetwork(t)
			if err := n.switchTo(before, ctx()); err != nil {
				t.Fatal(err)
			}
			old := before.History[0].Set
			ip := netip.MustParseAddr("11.22.44.55")
			other := netip.MustParseAddr("11.22.44.57")
			live[old] = map[netip.Addr]int{ip: 1200}
			if tc.stage == "prior-partial" {
				live[old][other] = 600
			}
			deadline := recallClock(t) + 1200
			if before.Config.CheckedDNS && tc.stage != "to-stock-empty" {
				if err := n.remember(gatePlan{old: {ip: true}}); err != nil {
					t.Fatal(err)
				}
				now := recallClock(t)
				r, err := readRecall(n.receiptPath(), now, false)
				if err != nil || len(r) != 1 {
					t.Fatal("initial receipt", err)
				}
				for key := range r {
					r[key] = deadline
				}
				if tc.stage == "migration-full" {
					for key, expires := range fullRecall(now) {
						if len(r) == recallMax {
							break
						}
						r[key] = expires
					}
				}
				if err := r.save(n.receiptPath()); err != nil {
					t.Fatal(err)
				}
			}
			writes := k.writes
			if tc.stage == "prior-drift" {
				clear(live)
			}
			dropped := false
			run := n.run
			n.run = func(cmd, input string) (string, error) {
				// The prior scope passed verification. Lose a member before
				// migration reads it again, while acquiring the new scope.
				if !dropped && strings.HasPrefix(cmd, "ipset create "+after.History[0].Set+" ") {
					switch tc.stage {
					case "prior-loss", "prior-partial", "prior-stock-loss":
						delete(live[old], ip)
						dropped = true
					case "prior-short":
						live[old][ip] = 7
						dropped = true
					}
				}
				if tc.stage == "migration-loss" && !dropped && cmd == "ipset -exist restore" {
					dropped = true
					return "", nil
				}
				return run(cmd, input)
			}
			n.prior = &before
			dns := n.dns
			n.dns = func(d string, refresh bool) error {
				if tc.stage == "dns-loss" {
					clear(live)
				}
				return dns(d, refresh)
			}
			stop := errors.New("commit interrupted")
			committed := false
			n.commit = func(string) error {
				if tc.stage == "commit-error" {
					return stop
				}
				committed = true
				if tc.stage == "post-commit-loss" {
					clear(live)
				}
				return nil
			}
			err := n.switchTo(after, ctx())
			switch tc.stage {
			case "to-stock-empty":
				// The receipt was empty. Migrate the live denial once,
				// without enabling receipt-based recovery in stock mode.
				if err != nil || !committed || live[after.History[0].Set][ip] != 1200 {
					t.Fatal("missed a live denial on return to stock", err)
				}
			case "prior-drift":
				if err == nil || err.Error() != "state_drift" || committed || k.writes != writes {
					t.Fatal("consumed incomplete prior history", err)
				}
			case "migration-full":
				if !errors.Is(err, errRecall) || committed {
					t.Fatal("accepted migration at capacity", err)
				}
			case "prior-loss", "prior-partial", "prior-short", "prior-stock-loss":
				if !dropped || !errors.Is(err, errRecall) || committed {
					t.Fatal("accepted a diminished prior history", err)
				}
			case "migration-loss":
				if !dropped || committed != (err == nil) || committed && live[after.History[0].Set][ip] == 0 {
					t.Fatal("committed an unconfirmed migration", err)
				}
			case "dns-loss", "post-commit-loss":
				if !errors.Is(err, errRecall) || committed != (tc.stage == "post-commit-loss") {
					t.Fatal("failed to detect receipt loss across persistence", err)
				}
			case "commit-error":
				if !errors.Is(err, stop) || committed {
					t.Fatal("missed interruption", err)
				}
			default:
				if err != nil || !committed {
					t.Fatal("policy change failed", err)
				}
			}
			if err != nil && tc.stage != "prior-drift" {
				if a, err := loadOwners(n.journal); err != nil || a.Admitted != "" {
					t.Fatal("admitted an interrupted revision", err)
				}
			}
			current := before
			if committed {
				current = after
			}
			// Undo or restart using only the durable revision and the RAM
			// receipt, after erasing all live memberships.
			n.prior, n.commit, n.dns, n.run = nil, nil, dns, run
			clear(live)
			if tc.keep && n.verify(current, ctx()) == nil {
				t.Fatal("undetected migrated history loss")
			}
			if err := n.switchTo(current, ctx()); err != nil || n.verify(current, ctx()) != nil {
				t.Fatal("failed to recover the durable policy", err)
			}
			ttl := live[current.History[0].Set][ip]
			if tc.keep && (ttl < 1 || int64(ttl)+2 < deadline-recallClock(t) || ttl > 1200 || len(live) != 1) ||
				!tc.keep && len(live) != 0 {
				t.Fatal("wrong recovery scope or expiry")
			}
		})
	}
}
