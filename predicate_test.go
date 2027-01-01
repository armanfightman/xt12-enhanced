package main

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

// Interpret the emitted GUARD for a public UDP datagram without a stale NAT
// binding. A packet leaving the chain must carry its original mark.
func predicateAllows(t *testing.T, rules [][]string, source, dev string, initial uint32, sets map[string]bool) bool {
	mark := initial
	field := func(s string) uint32 {
		value, mask, _ := strings.Cut(s, "/")
		v, err := strconv.ParseUint(value, 0, 32)
		if err != nil || mask != "0xf000" || v&^0xf000 != 0 {
			t.Fatalf("unexpected MARK field %q", s)
		}
		return uint32(v)
	}
next:
	for _, args := range rules {
		for len(args) > 0 {
			invert := args[0] == "!"
			if invert {
				args = args[1:]
			}
			op, arg := args[0], args[1]
			args = args[2:]
			var match bool
			switch op {
			case "-o":
				match = arg == dev
			case "-s":
				match = arg == source+"/32"
			case "-d":
				match = netip.MustParsePrefix(arg).Contains(netip.MustParseAddr("11.22.44.57"))
			case "-m":
				if arg != "set" && arg != "mark" {
					t.Fatal("unknown match module", arg)
				}
				continue
			case "--match-set":
				if args[0] != "dst" {
					t.Fatal("wrong set direction")
				}
				match, args = sets[arg], args[1:]
			case "--mark":
				match = mark&0xf000 == field(arg)
			case "-j":
				switch arg {
				case "DROP":
					return false
				case "RETURN":
					break next
				case "MARK":
					if len(args) != 2 || args[0] != "--set-xmark" {
						t.Fatal("unexpected mark action", args)
					}
					mark = mark&^0xf000 ^ field(args[1])
					continue next
				}
				t.Fatal("unknown action", arg)
			default:
				t.Fatal("unsupported condition", op)
			}
			if match == invert {
				continue next
			}
		}
	}
	if mark != initial {
		t.Fatalf("mark changed on %s: %#x -> %#x", dev, initial, mark)
	}
	return true
}

func predicateConfig(n int) Config {
	c := Config{Version: 1}
	for i := range n {
		c.Rules = append(c.Rules, Rule{ID: fmt.Sprintf("r%d", i), Enabled: true, Priority: i + 1,
			Target: fmt.Sprintf("p%d.example", i), Via: "wgc1", Backup: "wgc2", Fallback: "block"})
	}
	return c
}

func checkPredicate(t *testing.T, cfg Config, c Context, tail int) {
	t.Helper()
	p, err := compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var rules [][]string
	var inverted []string
	for line := range strings.SplitSeq(p.firewall(c), "\n") {
		if !strings.HasPrefix(line, "-A "+guardChain+" ") || strings.Contains(line, " -p tcp ") {
			continue
		}
		f := strings.Fields(line)
		if len(line) >= 2048 || len(f) > 248 || strings.Count(line, "--match-set") > 32 {
			t.Fatalf("oversized predicate: %d bytes, %d fields", len(line), len(f))
		}
		for i, word := range f {
			if word == "--match-set" && f[i-1] == "!" {
				inverted = append(inverted, f[i+1])
			}
		}
		rules = append(rules, f[2:])
	}
	if len(inverted) != tail {
		t.Fatalf("packed %d selectors, want %d", len(inverted), tail)
	}
	for i, m := range p.Matches[len(p.Matches)-tail:] {
		if inverted[i] != m.Set {
			t.Fatal("crossed a selector boundary", i)
		}
	}
	const base = uint32(0xade509b7)
	dst := netip.MustParseAddr("11.22.44.57")
	check := func(names ...string) {
		sets := map[string]bool{}
		for _, name := range names {
			sets[name] = true
		}
		// Oracle uses the original priority list, independent of packet
		// compaction, chunk boundaries and the placement of history tests.
		for _, src := range []string{"192.168.10.2", "192.168.10.3"} {
			want, priority := "wan", 10000
			for _, m := range p.Matches {
				if (m.Source == "" || m.Source == src) && (sets[m.Set] || m.Prefix.Contains(dst)) {
					want, priority = m.via(c), m.Priority
					break
				}
			}
			if want == "wan" {
				want = c.WAN
				for _, h := range p.History {
					if h.Priority < priority && (h.Source == "" || h.Source == src) && sets[h.Set] {
						want = ""
					}
				}
			}
			for _, dev := range []string{c.WAN, "wgc1", "wgc2", "wgc3", "other"} {
				if predicateAllows(t, rules, src, dev, base, sets) != (dev == want) {
					t.Fatalf("source %s, sets %v, output %s, expected only %q", src, names, dev, want)
				}
			}
		}
	}
	check()
	last := p.Matches[len(p.Matches)-1].Set
	for _, m := range p.Matches {
		if m.Set != "" {
			check(m.Set)
			check(m.Set, last)
		}
	}
	for _, h := range p.History {
		check(h.Set)
		check(h.Set, p.Matches[1].Set)
		check(h.Set, last)
	}
	if tail == len(p.Matches) && tail >= 16 {
		// Denials must be tested after the scan, including when a DNS
		// reply races a failed insert into a full positive set.
		_, table, _ := strings.Cut(p.firewall(c), "-A "+guardChain+" ")
		for _, h := range p.History {
			if strings.Index(table, h.Set) < strings.LastIndex(table, "! --match-set ") {
				t.Fatal("history moved before primary")
			}
		}
		for i := uint32(1); i < 16; i++ {
			initial := base | i<<12
			for _, sets := range []map[string]bool{nil, {p.Matches[0].Set: true}, {last: true}} {
				if predicateAllows(t, rules, "192.168.10.2", c.WAN, initial, sets) {
					t.Fatalf("WAN accepted incoming mark %#x", initial)
				}
			}
			if !predicateAllows(t, rules, "192.168.10.2", p.Matches[0].via(c), initial, map[string]bool{last: true}) {
				t.Fatal("temporary WAN mark affected tunnel traffic")
			}
		}
	}
}

func TestPredicateBoundaries(t *testing.T) {
	for _, n := range []int{15, 16, 31, 32, 33, 63, 64, 65, 95, 96} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			tail := n
			if n < 16 {
				tail = 0
			}
			c := ctx()
			checkPredicate(t, predicateConfig(n), c, tail)
			c.Links["wgc1"], c.Links["wgc2"] = c.Links["wgc2"], c.Links["wgc1"]
			checkPredicate(t, predicateConfig(n), c, tail)
		})
	}
}

func TestPredicatePriority(t *testing.T) {
	cfg := predicateConfig(68)
	r := cfg.Rules
	r[0].Via, r[0].Backup = "wgc3", ""
	r[1].Via, r[1].Backup, r[1].Fallback = "wan", "", "wan"
	r[2].Source = "192.168.10.3"
	checkPredicate(t, cfg, ctx(), 65)
	r[3].Via, r[3].Backup = "wgc3", ""
	checkPredicate(t, cfg, ctx(), 64)
	r[3].Via, r[3].Fallback = "wgc1", "wan"
	checkPredicate(t, cfg, ctx(), 65)
	c := ctx()
	c.Links["wgc1"] = Link{}
	checkPredicate(t, cfg, c, 64)
	r[3].Target = "11.22.44.58"
	checkPredicate(t, cfg, ctx(), 64)
	r[3].Target = "11.22.44.57"
	r[3].Source = "192.168.10.2"
	checkPredicate(t, cfg, ctx(), 64)
	for i := 60; i < len(r); i++ {
		r[i].Source = "192.168.10.3"
	}
	checkPredicate(t, cfg, ctx(), 0)
}

func TestPredicateWANFallback(t *testing.T) {
	cfg := predicateConfig(33)
	for i := range cfg.Rules {
		cfg.Rules[i].Backup, cfg.Rules[i].Fallback = "", "wan"
	}
	c := ctx()
	checkPredicate(t, cfg, c, 33)
	c.Links["wgc1"] = Link{}
	checkPredicate(t, cfg, c, 0)
}
