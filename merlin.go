package main

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const beginDNS = "# XT12 Enhanced begin\n"
const endDNS = "# XT12 Enhanced end\n"

func localTable(lines string) bool {
	for _, line := range strings.Split(lines, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		p, e := netip.ParsePrefix(f[0])
		if e != nil || !p.Addr().Is4() || !p.Addr().IsPrivate() || p != p.Masked() {
			return false
		}
		valid := false
		for _, block := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
			r := netip.MustParsePrefix(block)
			if r.Contains(p.Addr()) && p.Bits() >= r.Bits() {
				valid = true
			}
		}
		if !valid || !slices.Contains(f, "dev") || slices.Contains(f, "via") {
			return false
		}
	}
	return true
}

type Host struct {
	home, ram, web, hooks, dnsFile, director, dnsPIDFile string
	run                                                  Runner
}

func router() Host {
	return Host{"/jffs/addons/xt12e", "/tmp/xt12e", "/www/user", "/jffs/scripts", "/etc/dnsmasq.conf", "/jffs/openvpn/vpndirector_rulelist", "/var/run/dnsmasq.pid", system}
}
func (h Host) nv(key string) string {
	v, e := h.run("nvram get "+key, "")
	if e != nil {
		return "?"
	}
	return v
}

// Only this release has passed the offline layout and command checks.
func (h Host) qualifiedFirmware() bool {
	return h.nv("firmver") == "3.0.0.6" && h.nv("buildno") == "102.10" && h.nv("extendno") == "0"
}
func (h Host) compatible() error { return h.checkHost(false) }
func (h Host) checkHost(cleanup bool) error {
	if h.nv("productid") != "XT12" || h.nv("sw_mode") != "1" || !slices.Contains([]string{"", "0"}, h.nv("re_mode")) || h.nv("x_Setting") != "1" {
		return errors.New("primary_only")
	}
	if cleanup {
		return nil
	}
	if !slices.Contains(strings.Fields(h.nv("rc_support")), "am_addons") || h.nv("jffs2_scripts") != "1" {
		return errors.New("addons_disabled")
	}
	if !h.qualifiedFirmware() {
		return errors.New("firmware")
	}
	return nil
}

// A firmware change must not require activating the old policy. On an
// unknown build only allow cleanup after a verified quiescent transition.
func (h Host) cleanupPreflight() error {
	if err := h.checkHost(true); err != nil {
		return err
	}
	if !slices.Contains(strings.Fields(h.nv("rc_support")), "am_addons") {
		return errors.New("addons_disabled")
	}
	if h.qualifiedFirmware() {
		return nil
	}
	if h.network().inactive() != nil || h.verifyDNS("") != nil {
		return errors.New("firmware_live_state")
	}
	return nil
}

func (h Host) links() Links {
	links := Links{}
	var active []string
	for i := 1; i <= 5; i++ {
		dev := "wgc" + strconv.Itoa(i)
		l := Link{Configured: h.nv(dev+"_enable") == "1"}
		if l.Configured {
			active = append(active, dev)
		}
		links[dev] = l
	}
	// Only positive matches with an explicit table name and both halves
	// on that device may replace the individual read. In particular, never
	// combine half-defaults belonging to two different routing tables.
	tables := make(map[string][]string)
	if len(active) > 1 {
		if routes, err := h.run("ip -4 route show table all", ""); err == nil {
			for line := range strings.SplitSeq(routes, "\n") {
				f := strings.Fields(line)
				i := slices.Index(f, "table")
				if i < 1 || i+1 >= len(f) || !links[f[i+1]].Configured || slices.Contains(f[i+2:], "table") {
					continue
				}
				dev := f[i+1]
				tables[dev] = append(tables[dev], line)
			}
		}
	}
	for _, dev := range active {
		l := links[dev]
		l.Ready = pairedRoutes(strings.Join(tables[dev], "\n"), dev)
		if !l.Ready {
			table, e := h.run("ip -4 route show table "+dev, "")
			l.Ready = e == nil && pairedRoutes(table, dev)
		}
		links[dev] = l
	}
	// With multiple slots the "all" format adds the device in the first
	// column. Fall back to the original per-device query on command errors.
	handshakes := func(dev string) bool {
		rows, err := h.run("wg show "+dev+" latest-handshakes", "")
		if err != nil {
			return false
		}
		now := time.Now().Unix()
		seen := map[string]bool{}
		for row := range strings.SplitSeq(rows, "\n") {
			f := strings.Fields(row)
			if len(f) == 0 {
				continue
			}
			slot := dev
			if dev == "all" {
				slot, f = f[0], f[1:]
			}
			link := links[slot]
			if !link.Configured {
				continue
			}
			// A handshake with another peer in a multi-peer slot does
			// not prove freshness of the peer carrying the default route.
			link.Recent = false
			if !seen[slot] && len(f) == 2 && validWGPeer(f[0]) {
				t, err := strconv.ParseInt(f[1], 10, 64)
				link.Recent = err == nil && t > 0 && t <= now && now-t <= 180
			}
			seen[slot] = true
			links[slot] = link
		}
		return true
	}
	if len(active) <= 1 || !handshakes("all") {
		for _, dev := range active {
			handshakes(dev)
		}
	}
	return links
}

var wanDevice = regexp.MustCompile(`^(eth|ppp|vlan)[0-9]+([.][0-9]+)?$`)

// A broad route containing both reserved and public addresses is not local.
func reservedRoute(s string) bool {
	p, e := netip.ParsePrefix(s)
	if a, err := netip.ParseAddr(s); err == nil {
		p = netip.PrefixFrom(a, a.BitLen())
		e = nil
	}
	if e != nil || !p.Addr().Is4() || p != p.Masked() {
		return false
	}
	for _, r := range special {
		if r.Contains(p.Addr()) && p.Bits() >= r.Bits() {
			return true
		}
	}
	return false
}
func (h Host) inspect(p Policy, links Links) (Context, error) {
	c := Context{Links: links}
	if len(p.Matches) == 0 {
		return c, nil
	}
	if h.nv("lan_ifname") != "br0" || h.nv("ipv6_service") != "disabled" {
		return c, errors.New("lan_ipv6")
	}
	if addresses, e := h.run("ip -6 -o addr show dev br0 scope global", ""); e != nil || addresses != "" {
		return c, errors.New("lan_ipv6")
	}
	if routes, e := h.run("ip -6 route show table all default", ""); e != nil || routes != "" {
		return c, errors.New("lan_ipv6")
	}
	if h.nv("qos_enable") != "0" || h.nv("wans_mode") == "lb" || !slices.Contains([]string{"wan none", "wan"}, h.nv("wans_dualwan")) {
		return c, errors.New("qos_dualwan")
	}
	if h.nv("vpndirector_rulelist") != "" {
		return c, errors.New("director_active")
	}
	if info, e := os.Stat(h.director); !os.IsNotExist(e) && (e != nil || info.Size() > 0) {
		return c, errors.New("director_active")
	}
	a, e := h.run("ip -4 -o addr show dev br0 scope global", "")
	fields := strings.Fields(a)
	i := slices.Index(fields, "inet")
	if e != nil || i < 0 || i+1 >= len(fields) || strings.Count(a, " inet ") != 1 {
		return c, errors.New("lan")
	}
	local, e := netip.ParsePrefix(fields[i+1])
	if e != nil || !local.Addr().Is4() || !local.Addr().IsPrivate() || local.Bits() < 8 || local.Bits() > 30 {
		return c, errors.New("lan")
	}
	c.LAN = local.Masked()
	var connected []string
	routes, e := h.run("ip -4 route show table main", "")
	if e != nil {
		return c, e
	}
	for _, line := range strings.Split(routes, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		j := slices.Index(f, "dev")
		if f[0] == "default" {
			if c.WAN != "" || j < 0 || j+1 >= len(f) || !wanDevice.MatchString(f[j+1]) || slices.Contains(f, "linkdown") || slices.Contains(f, "nexthop") {
				return c, errors.New("wan_route")
			}
			c.WAN = f[j+1]
		} else if !reservedRoute(f[0]) {
			if j < 0 || j+1 >= len(f) || !slices.Contains(f, "link") || !slices.Contains(f, "kernel") || slices.Contains(f, "via") {
				return c, errors.New("static_route")
			}
			connected = append(connected, f[j+1])
		}
	}
	for _, dev := range connected {
		if dev != c.WAN {
			return c, errors.New("static_route")
		}
	}
	if c.WAN == "" {
		return c, errors.New("wan_route")
	}
	if len(p.Sets) > 0 {
		raw, err := readLimit(h.dnsFile, 256*1024)
		if err != nil {
			return c, err
		}
		base, _, err := dnsContents(raw)
		if err != nil || !standaloneDNS(base) || p.Config.CheckedDNS && (!compatibleDNS(base, gateForward(p.DNS)) || !strings.Contains("\n"+base+"\n", "\nlisten-address="+local.Addr().String()+"\n")) {
			return c, errors.New("dns_conflict")
		}
		v, e := h.run("dnsmasq --version", "")
		if e != nil || !slices.Contains(strings.Fields(v), "ipset") {
			return c, errors.New("dnsmasq_ipset")
		}
	}
	checked := map[string]bool{}
	for _, m := range p.Matches {
		if m.Source != "" {
			device := netip.MustParseAddr(m.Source)
			if !c.LAN.Contains(device) || local.Addr() == device || device == c.LAN.Addr() || !c.LAN.Contains(device.Next()) {
				return c, errors.New("device_outside_lan")
			}
		}
		for _, dev := range []string{m.Via, m.Backup} {
			if dev == "" || dev == "wan" || checked[dev] {
				continue
			}
			checked[dev] = true
			if labSlot(dev) {
				nat, e := h.run("iptables -t nat -S POSTROUTING", "")
				rule := "-A POSTROUTING -s " + c.LAN.String() + " -o " + dev + " -j MASQUERADE"
				if e != nil || !slices.Contains(strings.Split(nat, "\n"), rule) {
					return c, errors.New("lab_nat")
				}
				table, e := h.run("ip -4 route show table "+labTable, "")
				links[dev] = Link{Configured: true, Ready: e == nil && pairedRoutes(table, dev)}
				continue
			}
			// An explicit default peer and NAT are required for this lab profile.
			aips := strings.Split(strings.ReplaceAll(h.nv(dev+"_aips"), " ", ""), ",")
			if !slices.Contains(aips, "0.0.0.0/0") || h.nv(dev+"_nat") != "1" {
				return c, errors.New("wg_settings")
			}
		}
	}
	// A recently unassigned tunnel can still receive a late TCP segment.
	// Retain its reset guard while the address exists and policy is active.
	owners, err := loadOwners(h.network().journal)
	if err != nil {
		return c, err
	}
	for _, dev := range owners.ReplySlots {
		checked[dev] = true
	}
	if len(checked) != 0 {
		list, err := h.run("ip -4 -o addr show", "")
		if err != nil {
			return c, errors.New("wg_addresses")
		}
		c.tunnelIPs, err = tunnelAddresses(list, checked, links)
		if err != nil {
			return c, err
		}
		c.wanNAT, err = directNAT(p, c, list)
		if err != nil {
			return c, err
		}
	}
	return c, nil
}

func wanHint(a netip.Addr) string {
	return "-p tcp -m tcp --tcp-flags SYN,ACK ACK -m conntrack --ctstate ESTABLISHED --ctrepldst " + a.String() + " --ctdir ORIGINAL -j RETURN"
}

// Only consider large global DNS policies. Device-only rules already have
// a cheap source test. Reuse the live address inventory, with no WAN probe.
func directNAT(p Policy, c Context, list string) (netip.Addr, error) {
	var zero, addr netip.Addr
	count := 0
	for line := range strings.SplitSeq(list, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		if dev, _, _ := strings.Cut(f[1], "@"); dev != c.WAN {
			continue
		}
		if len(f) < 4 || f[2] != "inet" {
			return zero, errors.New("wan_route")
		}
		prefix, err := netip.ParsePrefix(f[3])
		if err != nil || !prefix.Addr().Is4() {
			return zero, errors.New("wan_route")
		}
		addr = prefix.Addr()
		count++
		for _, tunnel := range c.tunnelIPs {
			// A shared NAT address would also block ordinary Internet
			// traffic in the stale-tunnel guard.
			if tunnel.ip == addr {
				return zero, errors.New("wg_addresses")
			}
		}
	}
	if count != 1 || !addr.IsGlobalUnicast() || c.LAN.Contains(addr) {
		return zero, nil
	}
	global := 0
	for _, m := range p.Matches {
		if m.Source == "" && m.Set != "" {
			global++
			if global == 16 {
				return addr, nil
			}
		}
	}
	return zero, nil
}

// Use live interface addresses, never provider text or the user's exported policy.
func tunnelAddresses(list string, used map[string]bool, links Links) ([]tunnelAddress, error) {
	var ips []tunnelAddress
	found := map[string]bool{}
	invalid := errors.New("wg_addresses")
	for line := range strings.SplitSeq(list, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		dev, _, _ := strings.Cut(f[1], "@")
		if !used[dev] || !routeSlot(dev) {
			continue
		}
		if len(f) < 4 || f[2] != "inet" {
			return nil, invalid
		}
		prefix, err := netip.ParsePrefix(f[3])
		if err != nil || !prefix.Addr().Is4() || !prefix.Addr().IsGlobalUnicast() {
			return nil, invalid
		}
		ips = append(ips, tunnelAddress{prefix.Addr(), dev})
		found[dev] = true
	}
	for dev := range used {
		if links[dev].Ready && !found[dev] {
			return nil, invalid
		}
	}
	slices.SortFunc(ips, func(a, b tunnelAddress) int {
		if a.ip != b.ip {
			return a.ip.Compare(b.ip)
		}
		return strings.Compare(a.dev, b.dev)
	})
	return slices.Compact(ips), nil
}

func dnsBlock(d string) string {
	if d == "" {
		return ""
	}
	return beginDNS + d + endDNS
}

func (h Host) inSet(set, ip string) (bool, error) {
	rows, err := h.run("ipset list "+set, "")
	if err != nil || !strings.Contains(rows, "Members:") {
		return false, errors.New("set_readback")
	}
	for line := range strings.SplitSeq(rows, "\n") {
		if f := strings.Fields(line); len(f) > 0 && f[0] == ip {
			return true, nil
		}
	}
	return false, nil
}

// A FIB query, not a connectivity test. No DNS, sockets or per-packet daemon.
func (h Host) lookup(source, target string) (string, error) {
	addr, e := netip.ParseAddr(source)
	if e != nil || !addr.Is4() || !addr.IsPrivate() {
		return "", errors.New("device")
	}
	dst, e := destination(target)
	if e != nil || dst.Bits() != 32 {
		return "", errors.New("target")
	}
	if _, err := os.Lstat(filepath.Join(h.home, "disabled")); !os.IsNotExist(err) {
		return "", errors.New("disabled")
	}
	p, e := h.stored("rules.json")
	if e != nil {
		return "", errors.New("stored_config")
	}
	if len(p.Matches) == 0 {
		return "", errors.New("no_rules")
	}
	links := h.links()
	if e = h.probes(p, links, false); e != nil {
		return "", e
	}
	c, e := h.verify(p, links)
	if e != nil {
		return "", e
	}
	if !c.LAN.Contains(addr) || addr == c.LAN.Addr() || !c.LAN.Contains(addr.Next()) {
		return "", errors.New("device_outside_lan")
	}
	rule, via := "-", "wan"
	priority := 10000
	for _, m := range p.Matches {
		if m.Source != "" && m.Source != source {
			continue
		}
		hit := m.Target == "*" || m.Prefix.Contains(dst.Addr())
		if m.Set != "" {
			hit, e = h.inSet(m.Set, dst.Addr().String())
			if e != nil {
				return "", e
			}
		}
		if hit {
			rule, via = m.ID, m.via(c)
			priority = m.Priority
			break
		}
	}
	if via == "wan" {
		for _, hist := range p.History {
			if hist.Priority >= priority {
				break
			}
			if hist.Source != "" && hist.Source != source {
				continue
			}
			blocked, e := h.inSet(hist.Set, dst.Addr().String())
			if e != nil {
				return "", e
			}
			if blocked {
				return "", errors.New("dns_history")
			}
		}
	}
	query := "ip -4 route get " + dst.Addr().String() + " from " + addr.String() + " iif br0"
	if via != "wan" {
		mark, _, _ := strings.Cut((Route{Device: via}).mark(), "/")
		query += " mark " + mark
	}
	s, e := h.run(query, "")
	f := strings.Fields(s)
	j := slices.Index(f, "dev")
	if e != nil || j < 0 || j+1 >= len(f) {
		return "", errors.New("route_unavailable")
	}
	dev := f[j+1]
	if via != "wan" && dev != via || via == "wan" && dev != c.WAN {
		return "", errors.New("unexpected_egress")
	}
	return fmt.Sprintf("rule=%s policy=%s fib=%s", rule, via, dev), nil
}
func dnsContents(b []byte) (string, string, error) {
	text := string(b)
	if !strings.Contains(text, beginDNS) && !strings.Contains(text, endDNS) {
		return text, "", nil
	}
	before, t, ok := strings.Cut(text, beginDNS)
	d, after, end := strings.Cut(t, endDNS)
	if !ok || !end || strings.Count(text, beginDNS) != 1 || strings.Count(text, endDNS) != 1 {
		return "", "", errors.New("dns_markers")
	}
	return before + after, d, nil
}

// Called synchronously by Merlin during dnsmasq startup, outside our lock.
func (h Host) postconf(path string) error {
	if path != h.dnsFile {
		return errors.New("dns_path")
	}
	if h.compatible() != nil {
		return nil
	}
	d, e := readLimit(filepath.Join(h.ram, "domains"), maxDNS)
	if os.IsNotExist(e) {
		d, e = []byte(h.coldGate()), nil
	}
	if e == nil && len(d) == 0 {
		return nil
	}
	if e != nil {
		return e
	}
	if !validDNS(string(d)) {
		return errors.New("dns_drift")
	}
	raw, e := readLimit(path, 256*1024)
	if e != nil {
		return e
	}
	base, current, e := dnsContents(raw)
	if e != nil || !compatibleDNS(base, string(d)) || current != "" && current != string(d) {
		return errors.New("dns_existing")
	}
	if current != "" {
		return nil
	}
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if e != nil {
		return e
	}
	_, e = f.WriteString("\n" + dnsBlock(string(d)))
	closeErr := f.Close()
	if e != nil {
		return e
	}
	return closeErr
}
func validDNS(block string) bool {
	if checked(block) {
		return validForward(block)
	}
	if block == "" {
		return true
	}
	if !strings.HasSuffix(block, "\n") {
		return false
	}
	for line := range strings.SplitSeq(strings.TrimSuffix(block, "\n"), "\n") {
		tail, ok := strings.CutPrefix(line, "ipset=/")
		name, sets, found := strings.Cut(tail, "/")
		normalized, e := domain(name)
		if !ok || !found || e != nil || normalized != name || strings.Count(sets, ",") >= 32 || strings.Count(sets, "x12e_") > 16 {
			return false
		}
		for set := range strings.SplitSeq(sets, ",") {
			if !validSet.MatchString(set) {
				return false
			}
		}
	}
	return true
}
func standaloneDNS(base string) bool {
	for line := range strings.SplitSeq(base, "\n") {
		key, _, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch strings.TrimSpace(key) {
		case "ipset", "nftset", "conf-file", "conf-dir", "conf-script":
			return false
		}
	}
	return true
}

// Other SDNs can have a resolver with the same executable name.
func (h Host) dnsPIDNumber() string {
	raw, e := readLimit(h.dnsPIDFile, 32)
	if e != nil {
		return ""
	}
	pid := strings.TrimSpace(string(raw))
	n, e := strconv.ParseUint(pid, 10, 32)
	if e != nil || n <= 1 || strconv.FormatUint(n, 10) != pid {
		return ""
	}
	return pid
}

func (h Host) dnsPID() string {
	pid := h.dnsPIDNumber()
	if pid == "" {
		return ""
	}
	all, e := h.run("pidof dnsmasq", "")
	if e != nil || !slices.Contains(strings.Fields(all), pid) {
		return ""
	}
	return pid
}

// dnsmasq writes its pidfile during startup. A later config rewrite
// invalidates our evidence even if it restored exactly the expected text.
// Equal timestamps cannot prove that a process actually loaded the bytes.
func (h Host) dnsGeneration() bool {
	pid, e := os.Lstat(h.dnsPIDFile)
	if e != nil || !pid.Mode().IsRegular() {
		return false
	}
	for _, path := range []string{h.dnsFile, filepath.Join(h.ram, "domains")} {
		f, e := os.Lstat(path)
		if e != nil || !f.Mode().IsRegular() || f.ModTime().After(pid.ModTime()) {
			return false
		}
	}
	return true
}
func (h Host) verifyDNS(expected string) error {
	if err := h.verifyDNSConfig(expected); err != nil {
		return err
	}
	if expected != "" && h.dnsPID() == "" {
		return errors.New("dns_drift")
	}
	return nil
}
func (h Host) verifyDNSConfig(expected string) error {
	raw, e := readLimit(h.dnsFile, 256*1024)
	if e != nil {
		return e
	}
	base, current, e := dnsContents(raw)
	if e != nil || current != expected {
		return errors.New("dns_drift")
	}
	if expected != "" {
		if !compatibleDNS(base, expected) {
			return errors.New("dns_conflict")
		}
		d, e := readLimit(filepath.Join(h.ram, "domains"), maxDNS)
		if e != nil || string(d) != expected || checked(expected) && !h.gateReady() || !h.dnsGeneration() {
			return errors.New("dns_drift")
		}
	}
	return nil
}
func (h Host) dns(d string, refresh bool) error {
	file := filepath.Join(h.ram, "domains")
	old, e := readLimit(file, maxDNS)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	raw, e := readLimit(h.dnsFile, 256*1024)
	if e != nil {
		return e
	}
	base, current, e := dnsContents(raw)
	if e != nil {
		return e
	}
	if !validDNS(current) || current != "" && current != d && current != string(old) {
		return errors.New("dns_existing")
	}
	if d != "" && !compatibleDNS(base, d) {
		return errors.New("dns_conflict")
	}
	if current != d && d != "" {
		if _, e = h.run("dnsmasq --test --conf-file=-", base+"\n"+dnsBlock(d)); e != nil {
			return errors.New("dns_syntax")
		}
	}
	if err := h.ensureGate(checked(d)); err != nil {
		return err
	}
	if !bytes.Equal(old, []byte(d)) {
		if e = atomicWrite(file, []byte(d), 0600); e != nil {
			return e
		}
	}
	if d == "" && current == "" {
		return nil
	}
	previous := h.dnsPID()
	if current == d && !refresh && previous != "" && h.dnsGeneration() && bytes.Equal(old, []byte(d)) {
		return nil
	}
	if _, e = h.run("service restart_dnsmasq", ""); e != nil {
		return errors.New("dns_restart")
	}
	for range 24 {
		time.Sleep(250 * time.Millisecond)
		if pid := h.dnsPID(); pid != "" && pid != previous && h.verifyDNS(d) == nil {
			return nil
		}
	}
	return errors.New("dns_timeout")
}
