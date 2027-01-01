package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const routeChain = "X12E_ROUTE"
const guardChain = "X12E_GUARD"
const replyChain = "X12E_REPLY"
const mask = "/0xf000"

type Link struct {
	Configured bool   `json:"configured"`
	Ready      bool   `json:"routes"`
	Recent     bool   `json:"handshake"`
	Probe      string `json:"probe,omitempty"`
}
type Links map[string]Link

type tunnelAddress struct {
	ip  netip.Addr
	dev string
}

type Context struct {
	WAN       string
	LAN       netip.Prefix
	Links     Links
	tunnelIPs []tunnelAddress
	wanNAT    netip.Addr
}
type Route struct {
	Pref   int
	Device string
	Deny   bool
}

func labSlot(dev string) bool { return labDevice != "" && dev == labDevice }

func routeSlot(dev string) bool { return tunnel.MatchString(dev) || labSlot(dev) }

func slotCount() int {
	if labDevice != "" {
		return 6
	}
	return 5
}
func (r Route) slot() int {
	if labSlot(r.Device) {
		return 6
	}
	return int(r.Device[3] - '0')
}
func (r Route) table() string {
	if labSlot(r.Device) {
		return labTable
	}
	return r.Device
}

func (r Route) mark() string {
	return fmt.Sprintf("0x%x000%s", 9+r.slot(), mask)
}
func (r Route) args() string {
	s := fmt.Sprintf("pref %d iif br0 fwmark %s ", r.Pref, r.mark())
	if r.Deny {
		return s + "prohibit"
	}
	return s + "lookup " + r.table()
}
func (r Route) matches(line string) bool {
	// iproute2 prints attributes in a different order than the command line.
	f := strings.Fields(line)
	if len(f) < 8 || f[0] != strconv.Itoa(r.Pref)+":" || f[1] != "from" || f[2] != "all" {
		return false
	}
	attrs := strings.Join(f[3:], " ")
	a, b := "fwmark "+r.mark(), "iif br0"
	s := " lookup " + r.table()
	if r.Deny {
		s = " prohibit"
	}
	return attrs == a+" "+b+s || attrs == b+" "+a+s
}
func (p Policy) routes() []Route {
	var result []Route
	for i := 1; i <= slotCount(); i++ {
		name := "wgc" + strconv.Itoa(i)
		if i == 6 {
			name = labDevice
		}
		for _, m := range p.Matches {
			if m.Via == name || m.Backup == name {
				pref := 13000 + 2*(i-1)
				result = append(result, Route{pref, name, false}, Route{pref + 1, name, true})
				break
			}
		}
	}
	return result
}
func (m Match) via(c Context) string {
	primary := c.Links[m.Via]
	if m.Via != "wan" && (!primary.Ready || primary.Probe == "down") {
		if !primary.Ready && m.Fallback == "wan" {
			return "wan"
		}
		if standby := c.Links[m.Backup]; m.Backup != "" && standby.Configured && standby.Ready && standby.Recent && (standby.Probe == "up" || standby.Probe == "" && primary.Probe == "") {
			return m.Backup
		}
	}
	return m.Via
}

// A preceding device catch-all shadows lower selectors for that same
// device in every link state. Other adjacent conditions may merge only
// with identical decisions. Keep DNS, IDs, priorities and diagnostics.
func (p Policy) packetMatches() []Match {
	out := make([]Match, 0, len(p.Matches))
	complete := make(map[string]bool)
	for _, next := range p.Matches {
		if complete[next.Source] {
			continue
		}
		if next.Target == "*" {
			complete[next.Source] = true
		}
		for len(out) > 0 {
			joined, ok := combine(out[len(out)-1], next)
			if !ok {
				break
			}
			next = joined
			out = out[:len(out)-1]
		}
		out = append(out, next)
	}
	return out
}

// Skip a long device-only suffix on unrelated direct traffic. Preserve every
// source test in the suffix itself. Never skip a global rule or an exception
// for a different client. The guard must still reject non-WAN egress.
func deviceSuffix(matches []Match) int {
	end := len(matches)
	if end < 8 || matches[end-1].Source == "" {
		return end
	}
	i := end - 1
	for i > 0 && matches[i-1].Source == matches[end-1].Source {
		i--
	}
	if end-i < 8 {
		return end
	}
	return i
}

// On the last run of global domain rules with the same actual VPN exit
// the guard needs only membership in ANY of the original sets. Priority
// before this suffix remains significant, including resolved WAN fallbacks.
func vpnSuffix(matches []Match, c Context) int {
	end := len(matches)
	if end < 16 {
		return end
	}
	dev := matches[end-1].via(c)
	if !routeSlot(dev) {
		return end
	}
	start := end
	for start > 0 {
		m := matches[start-1]
		if m.Source != "" || m.Set == "" || m.via(c) != dev {
			break
		}
		start--
	}
	if end-start < 16 {
		return end
	}
	return start
}

// No derived index. A direct packet can return only after missing every
// original selector. Merlin's restore accepts 40 negated set matches but
// rejects 41. Keep room for fixed arguments, even with a MARK target.
func guardVPN(add func(string), tail []Match, c Context, checkHistory func(int)) {
	const width = 32
	wan := "-o " + c.WAN
	// ROUTE clears our field on ingress. A stale nonzero field on
	// a direct packet must not count as a successful negative test.
	add(wan + " -m mark ! --mark 0x0" + mask + " -j DROP")
	for start := 0; start < len(tail); start += width {
		end := min(start+width, len(tail))
		var line strings.Builder
		line.WriteString(wan)
		for _, m := range tail[start:end] {
			line.WriteString(" -m set ! --match-set " + m.Set + " dst")
		}
		// Carry the result for exactly one instruction. Never save it
		// in conntrack or expose it beyond this chain. All other bits
		// are preserved. No other hook runs between these rules.
		add(line.String() + " -j MARK --set-xmark 0x1000" + mask)
		add(wan + " -m mark ! --mark 0x1000" + mask + " -j DROP")
		add(wan + " -j MARK --set-xmark 0x0" + mask)
	}
	// Keep the denial lookup last. dnsmasq can add a history entry
	// during a long scan, including when a positive set is full.
	checkHistory(10000)
	add(wan + " -j RETURN")
	// All WAN packets have terminated. The final non-WAN DROP in
	// firewall handles both unmatched addresses and all other exits.
	dev := tail[0].via(c)
	for _, m := range tail {
		add("-o " + dev + " -m set --match-set " + m.Set + " dst -j RETURN")
	}
}

func combine(a, b Match) (Match, bool) {
	if a.Source != b.Source || a.Via != b.Via || a.Backup != b.Backup || a.Fallback != b.Fallback {
		return Match{}, false
	}
	// Same device and decision even when DNS membership changes.
	if a.Target == "*" {
		return a, true
	}
	if b.Target == "*" {
		return b, true
	}
	if !a.Prefix.IsValid() || !b.Prefix.IsValid() {
		return Match{}, false
	}
	if a.Prefix.Bits() > b.Prefix.Bits() {
		a, b = b, a
	}
	if a.Prefix.Contains(b.Prefix.Addr()) {
		return a, true
	}
	if a.Prefix.Bits() != b.Prefix.Bits() {
		return Match{}, false
	}
	// Distinct equal-length children must cover the parent exactly.
	parent := netip.PrefixFrom(a.Prefix.Addr(), a.Prefix.Bits()-1).Masked()
	if !parent.Contains(b.Prefix.Addr()) {
		return Match{}, false
	}
	a.Prefix = parent
	a.Target = parent.String()
	return a, true
}

func (p Policy) firewall(c Context) string {
	if len(p.Matches) == 0 {
		return ""
	}
	p.Matches = p.packetMatches()
	suffix := deviceSuffix(p.Matches)
	vpn := vpnSuffix(p.Matches, c)
	var b strings.Builder
	// After a NAT path change a late segment to the old tunnel address
	// may hit local TCP. Its reset is router-originated and skips FORWARD.
	// Only TCP RST enters this chain. Never redirect local application data.
	// Keep loopback, LAN and each actual owning tunnel available. A new
	// uplink can appear before wan-event runs. No WAN name is assumed.
	if len(c.tunnelIPs) > 0 {
		fmt.Fprintf(&b, "-A %s -o lo -j RETURN\n-A %s -o br0 -j RETURN\n", replyChain, replyChain)
	}
	for i, a := range c.tunnelIPs {
		fmt.Fprintf(&b, "-A %s -s %s/32 -o %s -j RETURN\n", replyChain, a.ip, a.dev)
		if i+1 == len(c.tunnelIPs) || c.tunnelIPs[i+1].ip != a.ip {
			fmt.Fprintf(&b, "-A %s -s %s/32 -j DROP\n", replyChain, a.ip)
		}
	}
	fmt.Fprintf(&b, "-A %s -j RETURN\n", replyChain)
	for _, chain := range []string{routeChain, guardChain} {
		add := func(rule string) { fmt.Fprintf(&b, "-A %s %s\n", chain, rule) }
		// A renumbered LAN must not bypass the egress guard on br0.
		if chain == routeChain {
			add("! -s " + c.LAN.String() + " -j RETURN")
			add("-m mark ! --mark 0x0" + mask + " -j MARK --set-xmark 0x0" + mask)
		}
		for _, block := range reserved {
			add("-d " + block + " -j RETURN")
		}
		if chain == guardChain {
			// A retransmit after MASQUERADE teardown can be picked
			// up as a fresh flow by loose TCP tracking. Require a SYN
			// before creating any new outbound public WAN TCP binding.
			if len(p.routes()) > 0 {
				add("-o " + c.WAN + " -p tcp -m tcp ! --tcp-flags FIN,SYN,RST,ACK SYN -m conntrack --ctstate INVALID,NEW -j DROP")
			}
			// A stale WG SNAT binding must never follow a newly direct
			// route (including loss of DNS membership) to the WAN.
			for i, a := range c.tunnelIPs {
				if i == 0 || c.tunnelIPs[i-1].ip != a.ip {
					add("-o " + c.WAN + " -m conntrack --ctstate SNAT --ctrepldst " + a.ip.String() + " --ctdir ORIGINAL -j DROP")
				}
			}
		}

		// An existing WAN NAT binding is only a routing hint. A new SYN,
		// UDP and every WG flow always take the full path. The independent
		// FORWARD classifier still evaluates every packet: if membership
		// changed, block the obsolete WAN connection until a fresh SYN.
		if chain == routeChain && c.wanNAT.IsValid() {
			add(wanHint(c.wanNAT))
		}
		lookups := 0
		history := p.History
		// A lower direct selector must not turn a lost higher-priority
		// VPN answer into a WAN exception. Only examine earlier segments.
		checkHistory := func(priority int) {
			for len(history) > 0 && history[0].Priority < priority {
				h := history[0]
				history = history[1:]
				src := ""
				if h.Source != "" {
					src = "-s " + h.Source + "/32 "
				}
				add(src + "-o " + c.WAN + " -m set --match-set " + h.Set + " dst -j DROP")
			}
		}
		for i, m := range p.Matches {
			if chain == guardChain && i == vpn {
				guardVPN(add, p.Matches[i:], c, checkHistory)
				break
			}
			if i == suffix {
				other := "! -s " + m.Source + "/32"
				if chain == guardChain {
					// This client will skip the device suffix, including
					// the terminal history tests. Enforce its history here.
					for _, h := range p.History {
						if h.Source == m.Source {
							continue
						}
						src := other
						if h.Source != "" {
							src = "-s " + h.Source + "/32"
						}
						add(src + " -m set --match-set " + h.Set + " dst -j DROP")
					}
					other += " -o " + c.WAN
				}
				add(other + " -j RETURN")
			}
			cond := ""
			if m.Source != "" {
				cond = "-s " + m.Source + "/32 "
			}
			if m.Set != "" {
				cond += "-m set --match-set " + m.Set + " dst"
			} else if m.Target == "*" {
				cond = strings.TrimSpace(cond)
			} else {
				cond += "-d " + m.Prefix.String()
			}
			dev := m.via(c)
			if chain == routeChain {
				if dev != "wan" {
					add(cond + " -j MARK --set-xmark " + (Route{Device: dev}).mark())
					// The initial clear makes a nonzero reserved field conclusive.
					// Never re-run a dynamic selector to decide whether to return.
					// Check long runs periodically so a hot early match need
					// not scan all remaining independent sets.
					if m.Set != "" {
						lookups++
					}
					if i+1 < len(p.Matches) && (p.Matches[i+1].via(c) != dev || lookups == 8) {
						add("-m mark ! --mark 0x0" + mask + " -j RETURN")
						lookups = 0
					}
					continue
				}
			} else {
				// Check the independently classified egress even for ESTABLISHED
				// flows, explicit direct exceptions and a resolved WAN fallback.
				if dev == "wan" {
					checkHistory(m.Priority)
					dev = c.WAN
				}
				before, set, found := strings.Cut(cond, "-m set ")
				guard := strings.TrimSpace(strings.TrimSpace(before) + " ! -o " + dev)
				if found {
					guard += " -m set " + set
				}
				add(guard + " -j DROP")
				// For a dynamic selector the two outcomes must be disjoint.
				// A mismatched egress never gets a second lookup (or a RETURN
				// if the set changed between these two rules).
				if found {
					add(strings.TrimSpace(before+"-o "+dev) + " -m set " + set + " -j RETURN")
					continue
				}
			}
			add(cond + " -j RETURN")
		}
		if chain == guardChain {
			checkHistory(10000)
			add("! -o " + c.WAN + " -j DROP")
		}
	}
	return b.String()
}

func pairedRoutes(text, device string) bool {
	low, high := false, false
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || slices.Contains(fields, "linkdown") {
			continue
		}
		idx := slices.Index(fields, "dev")
		if idx < 0 || idx+1 >= len(fields) || fields[idx+1] != device {
			continue
		}
		switch fields[0] {
		case "0.0.0.0/1":
			low = true
		case "128.0.0.0/1":
			high = true
		}
	}
	return low && high
}
