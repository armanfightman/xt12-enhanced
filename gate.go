package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// The opt-in profile has exactly one trusted local recursive upstream.
// dnsmasq owns LAN DNS and DHCP. It cannot acknowledge protected cache
// hits independently or write an ipset in this profile.
const gateHeader = "no-hosts\ncache-size=0\n"
const gateTarget = "127.0.0.1#955"
const gateFile = "dns-owner"
const gateDiagnostic = "dns-last-failure"

func checked(d string) bool { return strings.HasPrefix(d, gateHeader) }

func gateForward(raw string) string {
	if raw == "" {
		return ""
	}
	var out strings.Builder
	out.WriteString(gateHeader)
	for line := range strings.SplitSeq(strings.TrimSuffix(raw, "\n"), "\n") {
		name, _, _ := strings.Cut(strings.TrimPrefix(line, "ipset=/"), "/")
		out.WriteString("server=/" + name + "/" + gateTarget + "\n")
	}
	return out.String()
}

func validForward(d string) bool {
	rest, ok := strings.CutPrefix(d, gateHeader)
	if !ok || rest == "" || !strings.HasSuffix(rest, "\n") {
		return false
	}
	prev := ""
	for line := range strings.SplitSeq(strings.TrimSuffix(rest, "\n"), "\n") {
		name, target, found := strings.Cut(strings.TrimPrefix(line, "server=/"), "/")
		norm, err := domain(name)
		if !strings.HasPrefix(line, "server=/") || !found || target != gateTarget || err != nil || norm != name || line <= prev || under(name, "lan") {
			return false
		}
		prev = line
	}
	return true
}

// Refuse competing routes, aliases, host files, response rewriting,
// positive cache floors and additional resolvers. Expand the allowlist only
// with evidence from the target resolver. The default profile is unchanged.
func compatibleDNS(base, d string) bool {
	if !standaloneDNS(base) {
		return false
	}
	if !checked(d) {
		return true
	}
	if !validForward(d) {
		return false
	}
	servers, listeners, local, bind := 0, 0, false, false
	dhcp, ignoreNames := false, false
	var offered []string
	var listen string
	for line := range strings.SplitSeq(base, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch line {
		case "no-resolv":
			local = true
		case "server=127.0.0.1#11554":
			servers++
		case "bind-interfaces":
			bind = true
		case "dhcp-ignore-names":
			ignoreNames = true
		case "user=root", "pid-file=/var/run/dnsmasq.pid", "domain=lan", "local=/lan/", "dhcp-authoritative", "dhcp-leasefile=/run/leases":
		default:
			key, v, _ := strings.Cut(line, "=")
			switch key {
			case "dhcp-option":
				opt, a, _ := strings.Cut(v, ",")
				if (opt != "3" && opt != "6") || !validDevice(a) {
					return false
				}
				offered = append(offered, a)
				dhcp = true
			case "dhcp-range":
				ip, params, _ := strings.Cut(v, ",")
				if !validDevice(ip) || params != "static,255.255.255.0,30m" {
					return false
				}
				dhcp = true
			case "dhcp-host":
				mac, ip, _ := strings.Cut(v, ",")
				if !gateMAC.MatchString(mac) || !validDevice(ip) {
					return false
				}
				dhcp = true
			case "listen-address":
				listen = v
				listeners++
				if a, err := netip.ParseAddr(v); err != nil || !a.Is4() || !a.IsPrivate() {
					return false
				}
			case "host-record":
				host, ip, _ := strings.Cut(v, ",")
				if label, ok := strings.CutSuffix(host, ".lan"); !ok || !labelPattern.MatchString(label) || !validDevice(ip) {
					return false
				}
			default:
				return false
			}
		}
	}
	for _, ip := range offered {
		if ip != listen {
			return false
		}
	}
	return local && servers == 1 && bind && listeners == 1 && (!dhcp || ignoreNames)
}

func (n Network) dnsBindings(p Policy, parked []string) (string, error) {
	raw, e := n.rawBindings(p, parked)
	if e == nil && p.Config.CheckedDNS {
		return gateForward(raw), nil
	}
	return raw, e
}

// Recover the forwarding boundary even on a cold dnsmasq restart before
// services-start. With no service / firewall, selected names cannot resolve.
func (h Host) coldGate() string {
	if _, e := os.Lstat(filepath.Join(h.home, "disabled")); !os.IsNotExist(e) {
		return ""
	}
	p, e := h.stored("rules.json")
	if e == nil && p.Config.CheckedDNS {
		return gateForward(p.DNS)
	}
	return ""
}

type gatePlan map[string]map[netip.Addr]bool

// Use the very same suffix expansion as dnsmasq, including source histories
// and parked positive selectors needed for rollback.
func gateIndex(raw string) map[string][]string {
	idx := make(map[string][]string)
	for line := range strings.SplitSeq(strings.TrimSuffix(raw, "\n"), "\n") {
		name, sets, ok := strings.Cut(strings.TrimPrefix(line, "ipset=/"), "/")
		if ok {
			idx[name] = strings.Split(sets, ",")
		}
	}
	return idx
}

func (plan gatePlan) add(idx map[string][]string, name string, records []proofRecord) bool {
	for name != "" {
		if sets := idx[name]; len(sets) != 0 {
			for _, set := range sets {
				if plan[set] == nil {
					plan[set] = map[netip.Addr]bool{}
				}
				for _, rr := range records {
					plan[set][rr.ip] = true
				}
			}
			return true
		}
		_, name, _ = strings.Cut(name, ".")
	}
	return false
}

var errGate = errors.New("dns_unconfirmed")

// Refresh to the configured per-set lifetime. This never shortens a
// previous classification of a shared address. The client receives <=300s.
// Partial ipset restores may leave denials; never roll back an unrelated IP.
func (plan gatePlan) apply(ctx context.Context, n Network, a Owners, p Policy) error {
	// A recent live grant needs neither a write nor a second inventory.
	// Always read actual membership, remaining time and the full firewall.
	hot := len(plan) > 0
	for set, ips := range plan {
		if ctx.Err() != nil {
			return errGate
		}
		_, budget := setBudget(set)
		if !gateMembers(set, ips, budget-60) {
			hot = false
			break
		}
	}
	if hot {
		if e := plan.confirm(n, a, p); e != nil {
			return e
		}
		return n.remember(plan)
	}

	before, e := n.gateInventory(a, p)
	if e != nil {
		return e
	}
	for set, ips := range plan {
		cap, _ := setBudget(set)
		size, ok := before.counts[set]
		if !ok {
			return errGate
		}
		if size+len(ips) >= cap {
			// Near capacity count only actual insertions. Renewals still
			// need their TTL refreshed and may not displace live entries.
			live := map[netip.Addr]int{}
			if n.mergeDenials(set, live) != nil {
				return errGate
			}
			for ip := range ips {
				if live[ip] == 0 {
					size++
				}
			}
			if size >= cap {
				return errSetFull
			}
		}
	}
	for _, hist := range []bool{true, false} {
		var batch strings.Builder
		for set, ips := range plan {
			if strings.HasPrefix(set, "x12h_") != hist {
				continue
			}
			_, ttl := setBudget(set)
			for ip := range ips {
				fmt.Fprintf(&batch, "add %s %s timeout %d\n", set, ip, ttl)
			}
		}
		if batch.Len() != 0 {
			if _, e = n.run("ipset -exist restore", batch.String()); e != nil {
				return errGate
			}
			if hist {
				if e = n.remember(plan); e != nil {
					return e
				}
			}
		}
	}
	for set, ips := range plan {
		if ctx.Err() != nil {
			return errGate
		}
		_, budget := setBudget(set)
		if gateMembers(set, ips, budget-60) {
			continue
		}
		live := map[netip.Addr]int{}
		if n.mergeDenials(set, live) != nil {
			return errGate
		}
		for ip := range ips {
			if live[ip] < budget-60 {
				return errGate
			}
		}
	}
	return plan.confirm(n, a, p)
}

func (plan gatePlan) confirm(n Network, a Owners, p Policy) error {
	i, e := n.gateInventory(a, p)
	if e != nil {
		return e
	}
	for set, ips := range plan {
		if i.counts[set] < len(ips) {
			return errGate
		}
	}
	return nil
}

var gateMAC = regexp.MustCompile("^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")

// gateAnswer builds exactly one 16-byte RR per address. Round elapsed
// time up. An answer with less than a second left must not be cached.
func ageGateAnswer(out []byte, records []proofRecord, elapsed time.Duration) bool {
	if len(records) == 0 || len(out) < 17+16*len(records) || elapsed < 0 || elapsed > 3*time.Second {
		return false
	}
	ttl := records[0].ttl
	if elapsed >= time.Duration(ttl)*time.Second {
		return false
	}
	ttl -= uint32((elapsed + time.Second - 1) / time.Second)
	for i := len(out) - 16*len(records); i < len(out); i += 16 {
		binary.BigEndian.PutUint32(out[i+6:], ttl)
	}
	return true
}

// A well-formed DO/CD request gets an explicit SERVFAIL with the
// original question. Only the error path ever accepts these flags.
func gateRefuse(q []byte) []byte {
	if len(q) < 12 {
		return nil
	}
	out := bytes.Clone(q[:12])
	out[2], out[3] = 0x81, 0x82
	clear(out[4:])
	if len(q) > 12+255+4+len(proofOPT) {
		return out
	}
	view := bytes.Clone(q)
	view[3] &^= 0x10
	if view[11] == 1 && len(view) >= 17+len(proofOPT) {
		view[len(view)-4] &^= 0x80
	}
	plain, _, _, opt := proofINQuestion(view)
	if plain == nil {
		return out
	}
	out[3] |= q[3] & 0x10
	out[5] = 1
	out = append(out, plain[12:]...)
	if opt {
		out = proofOffer(out)
		out[len(out)-4] |= q[len(q)-4] & 0x80
	}
	return out
}

func (n Network) gateInventory(a Owners, p Policy) (Inventory, error) {
	before, e := n.inventory(a, true)
	if e != nil || !before.matchesFirewall(a) || len(before.routes) != len(a.Routes) || len(before.full) > 0 || before.lostHistory(p) {
		return Inventory{}, errGate
	}
	for _, set := range a.Sets {
		if _, exists := before.counts[set]; !exists {
			return Inventory{}, errGate
		}
	}
	return before, nil
}
