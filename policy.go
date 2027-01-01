package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	maxConfig    = 32 << 10
	maxGroups    = 48
	maxRules     = 96
	maxAddresses = 2048
	maxDNS       = 96 << 10
)

// The only credential owner is the native client. A policy binds stable
// names to qualified slots without provisioning keys or network interfaces.
type Connection struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Slot    string `json:"slot"`
	Enabled bool   `json:"enabled"`
}

type Config struct {
	Connections []Connection  `json:"connections,omitempty"`
	Version     int           `json:"version"`
	Groups      []Group       `json:"groups"`
	Devices     []DeviceGroup `json:"devices,omitempty"`
	CheckedDNS  bool          `json:"checkedDNS,omitempty"`
	Rules       []Rule        `json:"rules"`
}
type Group struct {
	Name    string   `json:"name,omitempty"`
	ID      string   `json:"id"`
	Domains []string `json:"domains"`
}
type DeviceGroup struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
}
type Rule struct {
	ID       string `json:"id"`
	Priority int    `json:"priority"`
	Enabled  bool   `json:"enabled"`
	Source   string `json:"source,omitempty"`
	Target   string `json:"target"`
	Via      string `json:"via"`
	Fallback string `json:"fallback"`
	Backup   string `json:"backup,omitempty"`
}
type Match struct {
	Rule
	Domains   []string
	boundary  string
	historyID string
	Set       string
	Prefix    netip.Prefix
}

// An independent, longer-lived record of router DNS answers. It can
// only deny implicit WAN. It never grants access or chooses a tunnel.
type historySet struct {
	Source, Set string
	Priority    int
}

func (m Match) history() string {
	if m.Fallback != "block" {
		return ""
	}
	return m.historyID
}

type Policy struct {
	History []historySet
	Config  Config
	Matches []Match
	Sets    []string
	DNS     string
}

var (
	idPattern    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,23}$`)
	labelPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	letter       = regexp.MustCompile(`[a-z]`)
	tunnel       = regexp.MustCompile(`^wgc[1-5]$`)
)
var reservedID = regexp.MustCompile(`(?i)^(wan|wgc[0-9]+)$`)
var displayName = regexp.MustCompile(`^[\p{L}\p{Nd} ._()-]{1,48}$`)

func validName(s string) bool { return displayName.MatchString(s) && strings.TrimSpace(s) == s }

func validDevice(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4() && a.IsPrivate()
}

func (c Config) deviceGroups() (map[string][]string, error) {
	groups := make(map[string][]string, len(c.Devices))
	for _, g := range c.Devices {
		if !idPattern.MatchString(g.ID) || groups[g.ID] != nil || !validName(g.Name) || len(g.Addresses) == 0 || len(g.Addresses) > 16 {
			return nil, errors.New("device_group")
		}
		slices.Sort(g.Addresses)
		for i, addr := range g.Addresses {
			if !validDevice(addr) {
				return nil, errors.New("device")
			}
			if i > 0 && g.Addresses[i-1] == addr {
				return nil, errors.New("duplicate_device")
			}
		}
		groups[g.ID] = g.Addresses
	}
	return groups, nil
}

func (c Config) bindings() (map[string]Connection, error) {
	b := make(map[string]Connection, 2*len(c.Connections))
	for _, v := range c.Connections {
		if !idPattern.MatchString(v.ID) || reservedID.MatchString(v.ID) || labSlot(v.ID) || !validName(v.Name) ||
			!tunnel.MatchString(v.Slot) || b[v.ID].ID != "" || b[v.Slot].ID != "" {
			return nil, errors.New("connection")
		}
		b[v.ID], b[v.Slot] = v, v
	}
	return b, nil
}

// A disabled binding also prevents active rules using the old direct slot ID.
func resolveSlot(b map[string]Connection, id string, active bool) (string, error) {
	if v, ok := b[id]; ok {
		if active && !v.Enabled {
			return "", errors.New("connection_disabled")
		}
		return v.Slot, nil
	}
	if !routeSlot(id) {
		return "", errors.New("tunnel")
	}
	return id, nil
}

var reserved = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
	"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
}
var special = func() []netip.Prefix {
	result := make([]netip.Prefix, len(reserved))
	for i, block := range reserved {
		result[i] = netip.MustParsePrefix(block)
	}
	return result
}()

func domain(name string) (string, error) {
	if len(name) > 254 || strings.IndexFunc(name, func(r rune) bool { return r > 127 }) >= 0 {
		return "", errors.New("domain_ascii")
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	labels := strings.Split(name, ".")
	if len(labels) < 2 || len(name) > 253 || !letter.MatchString(labels[len(labels)-1]) {
		return "", errors.New("domain")
	}
	for _, s := range labels {
		if !labelPattern.MatchString(s) {
			return "", errors.New("domain_label")
		}
	}
	for _, s := range []string{"lan", "local", "localhost", "internal", "home.arpa", "in-addr.arpa", "ip6.arpa", "asusrouter.com", "router.asus.com", "router.asus.net"} {
		if under(name, s) {
			return "", errors.New("local_domain")
		}
	}
	return name, nil
}
func under(q, s string) bool { return q == s || strings.HasSuffix(q, "."+s) }

// Keep the full sorted list in the user's config. Redundant children
// must not invalidate learned addresses or trigger a resolver restart.
func suffixes(names []string, seen map[string]bool) []string {
	out := make([]string, 0, len(names))
next:
	for _, name := range names {
		for tail := name; ; {
			_, parent, ok := strings.Cut(tail, ".")
			if !ok {
				break
			}
			if seen[parent] {
				continue next
			}
			tail = parent
		}
		out = append(out, name)
	}
	return out
}
func destination(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if a, e := netip.ParseAddr(s); e == nil {
		p = netip.PrefixFrom(a, a.BitLen())
		err = nil
	}
	if err != nil || !p.Addr().Is4() || p != p.Masked() || p.Bits() < 8 {
		return netip.Prefix{}, errors.New("public_ipv4")
	}
	for _, block := range special {
		if p.Overlaps(block) {
			return netip.Prefix{}, errors.New("reserved_range")
		}
	}
	return p, nil
}

// encoding/json alone accepts repeated keys, case variants and missing booleans.
// Validate the exact wire shape before decoding the typed configuration.
func shape(d *json.Decoder, kind string) error {
	tok, err := d.Token()
	if err != nil || tok != json.Delim('{') {
		return errors.New("object")
	}
	required := map[string]string{
		"config":     "version groups rules",
		"group":      "id domains",
		"device":     "id name addresses",
		"rule":       "id priority enabled target via fallback",
		"connection": "id name slot enabled",
		"route":      "source target",
	}
	fields := strings.Fields(required[kind])
	seen := map[string]bool{}
	for d.More() {
		k, err := d.Token()
		key, ok := k.(string)
		extra := kind == "rule" && (key == "source" || key == "backup") ||
			kind == "config" && (key == "connections" || key == "devices" || key == "checkedDNS") ||
			kind == "group" && key == "name"
		if err != nil || !ok || seen[key] || !(slices.Contains(fields, key) || extra) {
			return errors.New("field")
		}
		seen[key] = true
		switch key {
		case "groups", "rules", "domains", "connections", "devices", "addresses":
			if t, e := d.Token(); e != nil || t != json.Delim('[') {
				return errors.New("array")
			}
			for d.More() {
				if key == "domains" || key == "addresses" {
					t, e := d.Token()
					if _, ok := t.(string); e != nil || !ok {
						if key == "addresses" {
							return errors.New("device")
						}
						return errors.New("domain")
					}
				} else if e := shape(d, strings.TrimSuffix(key, "s")); e != nil {
					return e
				}
			}
			if t, e := d.Token(); e != nil || t != json.Delim(']') {
				return errors.New("array_end")
			}
		default:
			t, e := d.Token()
			if _, nested := t.(json.Delim); e != nil || t == nil || nested || (key == "name" || key == "backup") && t == "" {
				return errors.New("scalar")
			}
		}
	}
	for _, k := range fields {
		if !seen[k] {
			return errors.New("required")
		}
	}
	if t, e := d.Token(); e != nil || t != json.Delim('}') {
		return errors.New("object_end")
	}
	return nil
}
func parse(raw []byte) (Policy, error) {
	if len(raw) > maxConfig || !utf8.Valid(raw) {
		return Policy{}, errors.New("size")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if e := shape(d, "config"); e != nil {
		return Policy{}, e
	}
	if _, e := d.Token(); e != io.EOF {
		return Policy{}, errors.New("trailing")
	}
	var c Config
	if json.Unmarshal(raw, &c) != nil {
		return Policy{}, errors.New("type")
	}
	return compile(c)
}
func compile(c Config) (Policy, error) {
	var p Policy
	if c.Version != 1 {
		return p, errors.New("version")
	}
	if len(c.Groups) > maxGroups || len(c.Devices) > maxGroups || len(c.Rules) > maxRules || len(c.Connections) > 5 {
		return p, errors.New("count")
	}
	bindings, err := c.bindings()
	if err != nil {
		return p, err
	}
	devices, err := c.deviceGroups()
	if err != nil {
		return p, err
	}
	groups := map[string][]string{}
	total := 0
	for i := range c.Groups {
		g := &c.Groups[i]
		if !idPattern.MatchString(g.ID) || groups[g.ID] != nil || len(g.Domains) == 0 || g.Name != "" && !validName(g.Name) {
			return p, errors.New("group")
		}
		seen := map[string]bool{}
		for j, s := range g.Domains {
			n, err := domain(s)
			if err != nil {
				return p, err
			}
			if seen[n] {
				return p, errors.New("duplicate_domain")
			}
			g.Domains[j] = n
			seen[n] = true
			total++
		}
		sort.Strings(g.Domains)
		groups[g.ID] = suffixes(g.Domains, seen)
	}
	ids, priorities := map[string]bool{}, map[int]bool{}
	setNames := map[string]string{}
	// Do not let a lower priority VPN history veto an earlier explicit
	// WAN exception. A possible direct rule separates the two ranges.
	boundary := ""
	sort.Slice(c.Rules, func(i, j int) bool { return c.Rules[i].Priority < c.Rules[j].Priority })
	for i := range c.Rules {
		r := &c.Rules[i]
		if !idPattern.MatchString(r.ID) || ids[r.ID] {
			return p, errors.New("rule_id")
		}
		ids[r.ID] = true
		if r.Priority < 1 || r.Priority > 9999 || priorities[r.Priority] {
			return p, errors.New("priority")
		}
		priorities[r.Priority] = true
		via, backup := r.Via, ""
		if via != "wan" {
			via, err = resolveSlot(bindings, via, r.Enabled)
			if err != nil {
				return p, err
			}
		}
		if labSlot(via) && r.Fallback != "block" {
			return p, errors.New("tunnel")
		}
		if r.Backup != "" {
			backup, err = resolveSlot(bindings, r.Backup, r.Enabled)
			if err != nil || labSlot(backup) || via == backup || via == "wan" || r.Fallback != "block" {
				return p, errors.New("backup")
			}
		}
		if r.Fallback != "block" && r.Fallback != "wan" || r.Via == "wan" && r.Fallback != "wan" {
			return p, errors.New("fallback")
		}
		sources := []string{r.Source}
		if id, ok := strings.CutPrefix(r.Source, "@"); ok {
			sources = devices[id]
			if len(sources) == 0 {
				return p, errors.New("missing_device_group")
			}
		} else if r.Source != "" && !validDevice(r.Source) {
			return p, errors.New("device")
		}
		var m Match
		var domains []string
		if r.Target == "*" {
			if r.Source == "" || r.Via == "wan" || r.Fallback != "block" {
				return p, errors.New("device_default")
			}
		} else if strings.HasPrefix(r.Target, "@") {
			domains = groups[r.Target[1:]]
			if len(domains) == 0 {
				return p, errors.New("missing_group")
			}
		} else if n, err := domain(r.Target); err == nil {
			r.Target = n
			domains = []string{n}
			total++
		} else {
			prefix, e := destination(r.Target)
			if e != nil {
				return p, errors.New("target")
			}
			m.Prefix = prefix
		}
		if !r.Enabled {
			continue
		}
		if len(p.Matches)+len(sources) > maxRules {
			return Policy{}, errors.New("match_limit")
		}
		m.Rule = *r
		m.Via, m.Backup = via, backup
		m.boundary = boundary
		if m.Fallback == "wan" {
			boundary = m.ID
		}
		// All suffixes in one group have identical policy. Share one kernel
		// lookup, even for multiple rules referring to the same membership.
		if len(domains) > 0 {
			key := strings.Join(domains, "\x00")
			digest := sha256.Sum256([]byte("group/v1\x00" + key))
			m.Set = fmt.Sprintf("x12e_%x", digest[:8])
			m.Domains = domains
			if known, ok := setNames[m.Set]; ok {
				if known != key {
					return p, errors.New("set_collision")
				}
			} else {
				setNames[m.Set] = key
			}
		}
		// Keep the named rule intact in Config. Only packet and DNS
		// consumers need a concrete source for each member's history.
		for _, source := range sources {
			m.Source = source
			p.Matches = append(p.Matches, m)
		}
	}
	if total > 512 {
		return p, errors.New("set_limit")
	}
	for s := range setNames {
		p.Sets = append(p.Sets, s)
	}
	sort.Strings(p.Sets)
	// A changed range gets its own set. Populating it before the commit
	// must not change the active range if the file transaction fails.
	type scope struct{ source, boundary string }
	ranges := map[scope][]string{}
	for _, m := range p.Matches {
		if m.Set != "" && m.Fallback == "block" {
			k := scope{m.Source, m.boundary}
			ranges[k] = append(ranges[k], m.Set)
		}
	}
	names := map[scope]string{}
	for k, sets := range ranges {
		slices.Sort(sets)
		key := "history/v1\x00" + k.source + "\x00" + k.boundary + "\x00" + strings.Join(slices.Compact(sets), "")
		d := sha256.Sum256([]byte(key))
		name := fmt.Sprintf("x12h_%x", d[:8])
		if _, ok := setNames[name]; ok {
			return Policy{}, errors.New("set_collision")
		}
		setNames[name] = key
		names[k] = name
	}
	for j := range p.Matches {
		m := &p.Matches[j]
		if m.Set == "" || m.Fallback != "block" {
			continue
		}
		m.historyID = names[scope{m.Source, m.boundary}]
		if !slices.ContainsFunc(p.History, func(h historySet) bool { return h.Set == m.historyID }) {
			p.History = append(p.History, historySet{m.Source, m.historyID, m.Priority})
		}
	}
	if p.DNS, err = dnsPlan(p.Matches); err != nil {
		return Policy{}, err
	}
	p.Config = c
	if data, _ := json.Marshal(c); len(data) > maxConfig {
		return Policy{}, errors.New("size")
	}
	return p, nil
}

func dnsPlan(matches []Match) (string, error) {
	names := map[string][]string{}
	seen := map[[2]string]bool{}
	for _, m := range matches {
		h := m.history()
		key := [2]string{m.Set, h}
		if m.Set == "" || seen[key] {
			continue
		}
		seen[key] = true
		for _, name := range m.Domains {
			names[name] = append(names[name], m.Set)
			if h != "" {
				names[name] = append(names[name], h)
			}
		}
	}
	lines := make([]string, 0, len(names))
	for n := range names {
		// dnsmasq uses the most specific suffix. Include its active ancestors.
		sets := make([]string, 0, 2)
		for suffix := n; suffix != ""; {
			sets = append(sets, names[suffix]...)
			_, suffix, _ = strings.Cut(suffix, ".")
		}
		sort.Strings(sets)
		sets = slices.Compact(sets)
		// Keep the v1 limit of 16 positive classifiers. A second
		// budget for history keeps even a 253-byte name under 1 KiB.
		primary := 0
		for _, s := range sets {
			if strings.HasPrefix(s, "x12e_") {
				primary++
			}
		}
		if primary > 16 || len(sets) > 32 {
			return "", errors.New("dns_depth")
		}
		lines = append(lines, "ipset=/"+n+"/"+strings.Join(sets, ",")+"\n")
	}
	sort.Strings(lines)
	d := strings.Join(lines, "")
	if len(d) > maxDNS {
		return "", errors.New("dns_size")
	}
	return d, nil
}
