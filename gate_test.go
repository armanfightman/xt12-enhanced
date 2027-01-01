package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestCheckedClientCache(t *testing.T) {
	records := []proofRecord{{ttl: 2}, {ttl: 2}}
	for _, tc := range []struct {
		elapsed time.Duration
		ttl     int
	}{
		{-1, -1}, {0, 2}, {time.Nanosecond, 1}, {time.Second, 1}, {time.Second + 1, 0}, {2 * time.Second, -1},
	} {
		out := make([]byte, 64)
		if ok := ageGateAnswer(out, records, tc.elapsed); ok != (tc.ttl >= 0) {
			t.Fatal(tc.elapsed)
		}
		if tc.ttl >= 0 {
			for _, off := range []int{38, 54} {
				if int(binary.BigEndian.Uint32(out[off:])) != tc.ttl {
					t.Fatal(tc.elapsed)
				}
			}
		}
	}
	if ageGateAnswer(nil, records, 0) || ageGateAnswer(make([]byte, 64), nil, 0) {
		t.Fatal("missing response")
	}
}

func TestCheckedNoAuthenticationClaim(t *testing.T) {
	for flags := 1; flags <= 3; flags++ {
		q := proofOffer(proofWireQuery([]byte("\x03cdn\x07example\x00")))
		if flags&1 != 0 {
			q[3] |= 0x10
		}
		if flags&2 != 0 {
			q[len(q)-4] |= 0x80
		}
		before := bytes.Clone(q)
		if plain, _, _, _ := proofINQuestion(q); plain != nil {
			t.Fatal("DO/CD admitted")
		}
		out := gateRefuse(q)
		if len(out) != len(q) || out[2] != 0x81 || out[3] != 0x82|q[3] || !bytes.Equal(out[4:], q[4:]) || !bytes.Equal(q, before) {
			t.Fatal("incorrect refusal")
		}
	}
}

func TestCheckedLocalResolver(t *testing.T) {
	d := gateForward(mustPolicy(t, gateStateConfig).DNS)
	if !compatibleDNS(gateStateBase, d) {
		t.Fatal("base")
	}
	for _, extra := range []string{
		"dnssec", "servers-file=/run/custom", "conf-file=x", "address=/media.example/#", "cname=media.example,printer.lan",
		"server=/media.example/127.0.0.1#955", "cache-size=1", "dhcp-host=02:00:00:00:00:01,192.168.10.3",
		"dhcp-ignore-names\ndhcp-option=6,192.168.10.8", "dhcp-ignore-names\ndhcp-option=3,192.168.10.8",
		"dhcp-ignore-names\ndhcp-host=02:00:00:00:00:01,192.168.10.3,some",
	} {
		if compatibleDNS(gateStateBase+extra+"\n", d) {
			t.Fatalf("bad local option admitted")
		}
	}
	if !compatibleDNS(gateStateBase+"dhcp-ignore-names\ndhcp-option=6,192.168.10.1\ndhcp-host=02:00:00:00:00:01,192.168.10.3\n", d) {
		t.Fatal("reservation")
	}
	for _, extra := range []string{"\n", d, "server=/other.example/127.0.0.1#954\n", "ipset=/example.com/x12e_aaaaaaaaaaaaaaaa\n"} {
		if validDNS(d + extra) {
			t.Fatal("invalid DNS block")
		}
	}
}

func TestCheckedWriteOrderAndLoss(t *testing.T) {
	p := mustPolicy(t, gateStateConfig)
	k := kernel()
	n := k.network(t)
	if err := n.switchTo(p, ctx()); err != nil {
		t.Fatal(err)
	}
	a, e := loadOwners(n.journal)
	if e != nil {
		t.Fatal(e)
	}
	set, hist := p.Sets[0], p.History[0].Set
	ip := netip.MustParseAddr("11.22.44.55")
	plan := gatePlan{set: {ip: true}, hist: {ip: true}}
	for _, loss := range []string{"", "history", "positive", "firewall", "disappeared"} {
		step := 0
		n.run = func(line, input string) (string, error) {
			if line == "ipset list -terse" && step != 0 && loss != "disappeared" {
				rows, e := k.run(line, input)
				return strings.ReplaceAll(rows, "Number of entries: 0", "Number of entries: 1"), e
			}
			if line == "ipset -exist restore" {
				if step == 0 && !strings.HasPrefix(input, "add "+hist+" ") || step == 1 && !strings.HasPrefix(input, "add "+set+" ") {
					t.Fatal("positive before denial")
				}
				step++
				if loss == "history" && step == 1 {
					return "", errGate
				}
				return "", nil
			}
			if line == "ipset list "+hist {
				return "Members:\n11.22.44.55 timeout 14399", nil
			}
			if line == "ipset list "+set {
				if loss == "positive" {
					return "Members:", nil
				}
				return "Members:\n11.22.44.55 timeout 3599", nil
			}
			if line == "iptables -t mangle -S" && step != 0 && loss == "firewall" {
				return "", nil
			}
			return k.run(line, input)
		}
		if e := plan.apply(context.Background(), n, a, p); (e == nil) != (loss == "") || step == 0 || loss == "history" && step != 1 {
			t.Fatalf("loss=%s writes=%d error=%v", loss, step, e)
		}
	}
}
