package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

// All calls use fixed programs and individual arguments. No shell is involved.
type Runner func(string, string) (string, error)

var validSet = regexp.MustCompile(`^x12[eh]_[0-9a-f]{16}$`)

type commandOutput struct{ data bytes.Buffer }

func (b *commandOutput) Write(p []byte) (int, error) {
	if b.data.Len()+len(p) > 256*1024 {
		return 0, errors.New("command_output")
	}
	return b.data.Write(p)
}

func system(line, input string) (string, error) {
	return runSystem(context.Background(), line, input, nil)
}

// An interrupted DNS worker may leave a running ipset writer. Pass the
// already held policy lock through exec until that writer has exited.
func runSystem(parent context.Context, line, input string, lock *os.File) (string, error) {
	args := strings.Fields(line)
	if line == "cru a xt12e" {
		args = append(args, cronJob)
	}
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	return withXtablesRetry(ctx, line, func() (string, int, error) {
		cmd := exec.CommandContext(ctx, args[0], args[1:]...)
		if lock != nil && line == "ipset -exist restore" {
			cmd.ExtraFiles = []*os.File{lock}
		}
		cmd.Stdin = strings.NewReader(input)
		// A daemon spawned by service may inherit stdout after its parent exits.
		// Let os/exec own the pipe so WaitDelay also bounds that case.
		var out commandOutput
		cmd.Stdout = &out
		cmd.WaitDelay = time.Second
		if cmd.Start() != nil {
			return "", -1, fmt.Errorf("start_%s", args[0])
		}
		if cmd.Wait() != nil {
			return "", cmd.ProcessState.ExitCode(), fmt.Errorf("exec_%s", args[0])
		}
		return strings.TrimSpace(out.data.String()), 0, nil
	})
}

// Other processes share the xtables lock. Exit 4 can mean resource contention.
// Retry only our two read-only snapshots, within the original command deadline.
func withXtablesRetry(ctx context.Context, line string, run func() (string, int, error)) (string, error) {
	for attempt := 1; ; attempt++ {
		out, code, err := run()
		if code != 4 || attempt >= 3 || (line != "iptables -t mangle -S" && line != "iptables -t nat -S POSTROUTING") {
			return out, err
		}
		select {
		case <-ctx.Done():
			return "", err
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".x12e-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(data); e == nil {
		e = f.Chmod(mode)
	}
	if e == nil {
		e = f.Sync()
	}
	if err := f.Close(); e == nil {
		e = err
	}
	if e != nil {
		return e
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	return syncParent(path)
}

// A rename has already taken effect if this sentinel is returned.
var errDurability = errors.New("directory_sync")

func syncParent(path string) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	f, e := os.Open(filepath.Dir(path))
	if e != nil {
		return errDurability
	}
	defer f.Close()
	if f.Sync() != nil {
		return errDurability
	}
	return nil
}
func removeDurable(path string) error {
	if e := os.Remove(path); e != nil {
		return e
	}
	return syncParent(path)
}
func readLimit(path string, limit int) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("unsafe_file")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return nil, errors.New("file_changed")
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(limit+1)))
	if len(b) > limit {
		return nil, errors.New("file_size")
	}
	return b, e
}

// The RAM journal identifies objects created by this boot. Never adopt an
// object merely because its name looks familiar.
type Owners struct {
	Sets        []string
	Routes      []Route
	Firewall    bool
	Fingerprint string
	Parked      []string `json:",omitempty"`
	Pending     string   `json:",omitempty"`
	Admitted    string   `json:",omitempty"`
	Refill      bool     `json:",omitempty"`
	ReplySlots  []string `json:",omitempty"`
}

func (p Policy) owners() Owners {
	sets := slices.Clone(p.Sets)
	for _, h := range p.History {
		sets = append(sets, h.Set)
	}
	a := Owners{Sets: sets, Routes: p.routes(), Firewall: len(p.Matches) > 0}
	if p.Config.CheckedDNS && len(p.Sets) > 0 {
		a.Admitted = revision(p)
	}
	return a
}

// Compare the ordered body of each owned chain, independent of how xtables
// orders the chains themselves. Missing or flushed chains may be rebuilt.
// Never flush a non-empty body which differs from the last successful write.
func chainProof(table string) string {
	var proof strings.Builder
	for _, j := range jumps {
		h := sha256.New()
		for line := range strings.SplitSeq(table, "\n") {
			if strings.HasPrefix(line, "-A "+j.chain+" ") {
				io.WriteString(h, line+"\n")
			}
		}
		fmt.Fprintf(&proof, "%x", h.Sum(nil))
	}
	return proof.String()
}
func (i Inventory) safeBodies(a Owners) bool {
	// A detached empty namesake after a firewall restart has no
	// remaining evidence of provenance. Never adopt it.
	for _, j := range jumps {
		chain, hook := j.chain, j.hook
		declared, attached, body := false, false, false
		for line := range strings.SplitSeq(i.table, "\n") {
			declared = declared || line == "-N "+chain
			attached = attached || line == "-A "+hook+" "+j.args()
			body = body || strings.HasPrefix(line, "-A "+chain+" ")
		}
		if declared && !attached && !body {
			return false
		}
	}
	live, empty := chainProof(i.table), chainProof("")
	if live == empty {
		return true
	}
	if !a.Firewall || len(a.Fingerprint) != len(live) {
		return false
	}
	for start := 0; start < len(live); start += 64 {
		actual := live[start : start+64]
		if actual != empty[start:start+64] && actual != a.Fingerprint[start:start+64] {
			return false
		}
	}
	return true
}
func (i Inventory) matchesFirewall(a Owners) bool {
	if _, err := i.chains(a.Firewall, a.Firewall); err != nil {
		return false
	}
	if !a.Firewall {
		return true
	}
	// A full match requires every body and every anchor below. This
	// implies safeBodies, whose partial checks are for recovery only.
	if chainProof(i.table) != a.Fingerprint {
		return false
	}
	for _, j := range jumps {
		chain, hook := j.chain, j.hook
		jump := "-A " + hook + " " + j.args()
		count, declared := 0, false
		for line := range strings.SplitSeq(i.table, "\n") {
			if line == "-N "+chain {
				declared = true
			}
			if !strings.HasPrefix(line, "-A "+hook+" ") {
				continue
			}
			if line == jump {
				count++
				continue
			}
			if j.first && count == 0 || !j.first && count != 0 {
				return false
			}
		}
		if count != 1 || !declared {
			return false
		}
	}
	return true
}
func (a Owners) merge(b Owners) Owners {
	for _, s := range b.Sets {
		if !slices.Contains(a.Sets, s) {
			a.Sets = append(a.Sets, s)
		}
	}
	for _, r := range b.Routes {
		if !slices.Contains(a.Routes, r) {
			a.Routes = append(a.Routes, r)
		}
	}
	a.Firewall = a.Firewall || b.Firewall
	return a
}
func (a Owners) save(file string) error {
	b, e := json.Marshal(a)
	if e != nil {
		return e
	}
	return atomicWrite(file, b, 0600)
}
func loadOwners(file string) (Owners, error) {
	var a Owners
	b, e := readLimit(file, 16384)
	if os.IsNotExist(e) {
		return a, nil
	}
	if e != nil || json.Unmarshal(b, &a) != nil {
		return Owners{}, errors.New("journal")
	}
	if canonical, _ := json.Marshal(a); string(canonical) != string(b) || len(a.Sets) > 4*maxRules || len(a.Parked) > maxRules || len(a.Routes) > 2*slotCount() {
		return Owners{}, errors.New("journal")
	}
	if a.Admitted != "" && !tokenPattern.MatchString(a.Admitted) {
		return Owners{}, errors.New("journal")
	}
	if a.Pending != "" && len(a.Pending) != len(jumps)*64 {
		return Owners{}, errors.New("journal")
	}
	for j, dev := range a.ReplySlots {
		if !routeSlot(dev) || slices.Contains(a.ReplySlots[:j], dev) {
			return Owners{}, errors.New("journal_reply")
		}
	}
	for j, s := range a.Parked {
		if !slices.Contains(a.Sets, s) || slices.Contains(a.Parked[:j], s) {
			return Owners{}, errors.New("journal_parked")
		}
	}
	for j, s := range a.Sets {
		if !validSet.MatchString(s) || slices.Contains(a.Sets[:j], s) {
			return Owners{}, errors.New("journal_set")
		}
	}
	for j, r := range a.Routes {
		if !routeSlot(r.Device) || slices.Contains(a.Routes[:j], r) {
			return Owners{}, errors.New("journal_route")
		}
		pref := 13000 + 2*(r.slot()-1)
		if r.Deny {
			pref++
		}
		if r.Pref != pref {
			return Owners{}, errors.New("journal_priority")
		}
	}
	return a, nil
}

type Inventory struct {
	unownedPref bool
	sdn         bool
	full        []string
	counts      map[string]int
	sets        []string
	routes      []Route
	table       string
}

func overlapMark(s string) bool {
	_, suffix, has := strings.Cut(s, "/")
	if !has {
		return true
	}
	n, e := strconv.ParseUint(suffix, 0, 32)
	return e != nil || n&0xf000 != 0
}
func mangleConflict(option, arg string) bool {
	value, _, _ := strings.Cut(arg, "/")
	bits, e := strconv.ParseUint(value, 0, 32)
	touches := e != nil || bits&0xf000 != 0
	switch option {
	case "--set-xmark", "--set-mark":
		return touches || overlapMark(arg)
	case "--mark":
		return overlapMark(arg)
	case "--nfmask", "--ctmask", "--xor-mark", "--or-mark":
		return touches
	case "--and-mark":
		return e != nil || bits&0xf000 != 0xf000
	}
	return false
}
func unsafeMarks(fields []string) bool {
	pair, nf, ct := false, false, false
	for j, word := range fields {
		switch word {
		case "--restore-mark", "--save-mark":
			pair = true
		case "--nfmask":
			nf = true
		case "--ctmask":
			ct = true
		case "--restore-skmark", "--hmark-offset", "--hmark-mod", "--map-mark", "--shift-left", "--shift-right":
			return true
		case "--mask":
			if pair && j+1 < len(fields) && !mangleConflict("--nfmask", fields[j+1]) {
				nf, ct = true, true
			}
		}
		if j+1 < len(fields) && mangleConflict(word, fields[j+1]) {
			return true
		}
	}
	// Both masks default to all ones when omitted, independently.
	return pair && (!nf || !ct)
}
func (i *Inventory) checkRules(lines string, owned Owners, active bool) error {
	for _, line := range strings.Split(lines, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		n, e := strconv.Atoi(strings.TrimSuffix(f[0], ":"))
		if e != nil || n < 0 || !strings.HasSuffix(f[0], ":") {
			return errors.New("ip_rules")
		}
		if n >= 13000 && n < 13000+2*slotCount() {
			found := false
			for _, r := range owned.Routes {
				if r.matches(line) {
					if slices.Contains(i.routes, r) {
						return errors.New("priority_in_use")
					}
					i.routes = append(i.routes, r)
					found = true
					break
				}
			}
			if !found && active {
				return errors.New("priority_in_use")
			}
			if !found {
				i.unownedPref = true
			}
		} else if active {
			if n == 20 && strings.Join(f, " ") == "20: from all lookup 8437" {
				i.sdn = true
				continue
			}
			if n >= 10000 && n <= 12220 {
				return errors.New("director_active")
			}
			switch strings.Join(f, " ") {
			case "0: from all lookup local", "32766: from all lookup main", "32767: from all lookup default":
				continue
			}
			if j := slices.Index(f, "fwmark"); j >= 0 && (j+1 >= len(f) || overlapMark(f[j+1])) {
				return errors.New("mark_in_use")
			}
			// Even a non-overlapping mark or a late rule can redirect an
			// unmarked exception before main. Require provable disjointness.
			j := slices.Index(f, "iif")
			if j < 0 || j+1 >= len(f) || f[j+1] == "br0" || strings.ContainsAny(f[j+1], "+*") || slices.Contains(f, "not") {
				return errors.New("route_conflict")
			}
		}
	}
	return nil
}

// This order also defines the journal fingerprint. Upgrade only while disabled.
type anchor struct {
	chain, hook, match string
	first              bool
}

func (a anchor) args() string { return a.match + " -j " + a.chain }

var jumps = [...]anchor{
	{routeChain, "PREROUTING", "-i br0", false},
	{guardChain, "FORWARD", "-i br0", true},
	{replyChain, "OUTPUT", "-p tcp -m tcp --tcp-flags RST RST", true},
}

func (i Inventory) chains(owned, active bool) (string, error) {
	var changes strings.Builder
	for _, j := range jumps {
		chain := j.chain
		jump := j.hook + " " + j.args()
		declared := false
		for _, line := range strings.Split(i.table, "\n") {
			switch {
			case line == "-N "+chain:
				declared = true
			case line == "-A "+jump:
				if !owned {
					return "", errors.New("foreign_reference")
				}
				changes.WriteString("-D " + jump + "\n")
			case strings.HasPrefix(line, "-A "+chain+" "):
				if !owned {
					return "", errors.New("foreign_chain")
				}
			case strings.Contains(line, "-j "+chain) || strings.Contains(line, "-g "+chain):
				return "", errors.New("foreign_reference")
			default:
				if active && !strings.HasPrefix(line, "-A "+routeChain+" ") && !strings.HasPrefix(line, "-A "+guardChain+" ") {
					if unsafeMarks(strings.Fields(line)) {
						return "", errors.New("mangle_conflict")
					}
				}
			}
		}
		if declared {
			if !owned {
				return "", errors.New("chain_in_use")
			}
			changes.WriteString("-F " + chain + "\n")
			if !active {
				changes.WriteString("-X " + chain + "\n")
			}
		} else if active {
			changes.WriteString("-N " + chain + "\n")
		}
		if active {
			if j.first {
				changes.WriteString("-I " + j.hook + " 1 " + j.args() + "\n")
			} else {
				changes.WriteString("-A " + jump + "\n")
			}
		}
	}
	return changes.String(), nil
}

type Network struct {
	run     Runner
	journal string
	dns     func(string, bool) error
	commit  func(string) error
	backup  func() (Policy, error)
	prior   *Policy
}

var errSetFull = errors.New("set_full")

func setBudget(name string) (int, int) {
	if strings.HasPrefix(name, "x12h_") {
		return 8192, 14400
	}
	return maxAddresses, 3600
}
func setOptions(name string) string {
	size, ttl := setBudget(name)
	return fmt.Sprintf("maxelem %d timeout %d", size, ttl)
}

// Read headers only. A matching name is insufficient evidence of the set's type.
func (i *Inventory) setHeaders(data string, a Owners) error {
	for _, part := range strings.Split("\n"+data, "\nName: ")[1:] {
		name, body, ok := strings.Cut(part, "\n")
		if !ok || slices.Contains(i.sets, name) {
			return errors.New("set_header")
		}
		i.sets = append(i.sets, name)
		if !slices.Contains(a.Sets, name) {
			continue
		}
		var kind, header string
		count := -1
		for line := range strings.SplitSeq(body, "\n") {
			if s, ok := strings.CutPrefix(line, "Type: "); ok {
				kind = s
			}
			if s, ok := strings.CutPrefix(line, "Header: "); ok {
				header = " " + s + " "
			}
			if s, ok := strings.CutPrefix(line, "Number of entries: "); ok {
				v, err := strconv.Atoi(s)
				if err == nil {
					count = v
				}
			}
		}
		capacity, ttl := setBudget(name)
		if kind != "hash:ip" || !strings.Contains(header, " family inet ") || !strings.Contains(header, fmt.Sprintf(" maxelem %d ", capacity)) || !strings.Contains(header, fmt.Sprintf(" timeout %d ", ttl)) || strings.Contains(header, " forceadd ") || count < 0 {
			return errors.New("set_mismatch")
		}
		if i.counts == nil {
			i.counts = map[string]int{}
		}
		i.counts[name] = count
		// The kernel can admit another element in an underfilled hash
		// region even at maxelem. Keep ownership and allow cleanup, but
		// never acknowledge this set as healthy or commit a new policy.
		if count >= capacity {
			i.full = append(i.full, name)
		}
	}
	if data != "" && len(i.sets) == 0 {
		return errors.New("set_header")
	}
	return nil
}

func (n Network) inventory(a Owners, active bool) (Inventory, error) {
	var i Inventory
	s, e := n.run("ipset list -terse", "")
	if e != nil {
		return i, e
	}
	if e = i.setHeaders(s, a); e != nil {
		return i, e
	}
	s, e = n.run("ip -4 rule show", "")
	if e != nil {
		return i, e
	}
	if e = i.checkRules(s, a, active); e != nil {
		return i, e
	}
	if i.sdn {
		routes, err := n.run("ip -4 route show table 8437", "")
		if err != nil || !localTable(routes) {
			return i, errors.New("sdn_routes")
		}
	}
	if active {
		var local, main int
		for line := range strings.SplitSeq(s, "\n") {
			switch strings.Join(strings.Fields(line), " ") {
			case "0: from all lookup local":
				local++
			case "32766: from all lookup main":
				main++
			}
		}
		if local != 1 || main != 1 {
			return i, errors.New("ip_rules")
		}
	}
	i.table, e = n.run("iptables -t mangle -S", "")
	return i, e
}

func (i Inventory) clean() error {
	if _, err := i.chains(false, false); err != nil || i.unownedPref {
		return errors.New("unowned_network")
	}
	for _, s := range i.sets {
		if validSet.MatchString(s) {
			return errors.New("unowned_network")
		}
	}
	return nil
}

// Losing the ledger must not turn a failed cleanup into a success report.
func (n Network) inactive() error {
	i, err := n.inventory(Owners{}, false)
	if err != nil {
		return err
	}
	return i.clean()
}

// When adding suffixes, carry only entries from a proper subset. Never
// attribute IPs of a removed suffix to the remaining sites. Keep the prior
// kernel set dormant for one rollback, with its original kernel timeouts.
func (n Network) seed(from, to string) error {
	history := strings.HasPrefix(to, "x12h_")
	var existing map[netip.Addr]int
	data, e := n.run("ipset save "+from, "")
	if e != nil {
		return e
	}
	var b strings.Builder
	count := 0
	for line := range strings.SplitSeq(data, "\n") {
		f := strings.Fields(line)
		if len(f) > 2 && f[0] == "create" && f[1] == from && f[2] == "hash:ip" {
			continue
		}
		if len(f) != 5 || f[0] != "add" || f[1] != from || f[3] != "timeout" {
			return errors.New("set_snapshot")
		}
		addr, e := netip.ParseAddr(f[2])
		ttl, err := strconv.Atoi(f[4])
		count++
		if e != nil || !addr.Is4() || err != nil || ttl < 0 || ttl > 3600 || count > maxAddresses {
			return errors.New("set_snapshot")
		}
		if ttl > 0 {
			if history {
				// Do not reset the remaining lifetime of a migrated denial
				// or an active entry during repair of a different range.
				if existing == nil {
					existing = map[netip.Addr]int{}
					if e := n.mergeDenials(to, existing); e != nil {
						return e
					}
				}
				if existing[addr] > 0 {
					continue
				}
				fmt.Fprintf(&b, "add %s %s\n", to, addr)
			} else {
				fmt.Fprintf(&b, "add %s %s timeout %d\n", to, addr, ttl)
			}
		}
	}
	if b.Len() > 0 {
		cmd := "ipset restore"
		if history {
			cmd = "ipset -exist restore"
		}
		_, e = n.run(cmd, b.String())
	}
	return e
}

func overlapsDNS(a, b Match) bool {
	for _, name := range a.Domains {
		for suffix := name; suffix != ""; {
			if _, ok := slices.BinarySearch(b.Domains, suffix); ok {
				return true
			}
			_, suffix, _ = strings.Cut(suffix, ".")
		}
	}
	return false
}

// Preserve denials where both suffixes and source scopes overlap.
// A new global range has just one history set, so merging device
// histories can conservatively deny WAN to additional clients until
// expiry. Never write into a previous generation here.
func (n Network) migrateHistory(p Policy, i Inventory) error {
	if n.prior == nil {
		return nil
	}
	var expected recall
	var previous map[string]map[netip.Addr]int64
	changed := false
	for _, h := range p.History {
		if slices.Contains(i.sets, h.Set) {
			continue
		}
		copied := map[string]bool{}
		remaining := map[netip.Addr]int{}
		for _, m := range p.Matches {
			if m.history() != h.Set {
				continue
			}
			for _, prev := range n.prior.Matches {
				from := prev.history()
				if prev.Source != "" && m.Source != "" && prev.Source != m.Source {
					continue
				}
				if from == "" || copied[from] || !slices.Contains(i.sets, from) {
					continue
				}
				if !overlapsDNS(m, prev) && !overlapsDNS(prev, m) {
					continue
				}
				copied[from] = true
				if expected == nil && (p.Config.CheckedDNS || n.prior.Config.CheckedDNS) {
					now, err := uptime()
					if err != nil {
						return errRecall
					}
					expected, err = readRecall(n.receiptPath(), now, false)
					if err != nil {
						return err
					}
					if n.prior.Config.CheckedDNS {
						previous = expected.bySet()
					}
				}
				if e := n.mergeDenials(from, remaining); e != nil {
					return e
				}
				if old := previous[from]; len(old) != 0 {
					now, err := uptime()
					if err != nil || !coversDenials(remaining, old, now, 1) {
						return errRecall
					}
				}
			}
		}
		if len(remaining) > 0 {
			if p.Config.CheckedDNS {
				now, err := uptime()
				if err != nil {
					return errRecall
				}
				if _, err = expected.include(h.Set, remaining, now); err != nil {
					return err
				}
				changed = true
			}
			var b strings.Builder
			for ip, ttl := range remaining {
				fmt.Fprintf(&b, "add %s %s timeout %d\n", h.Set, ip, ttl)
			}
			if _, e := n.run("ipset -exist restore", b.String()); e != nil {
				return e
			}
		}
	}
	if changed {
		if err := expected.save(n.receiptPath()); err != nil {
			return err
		}
		return n.reconcileRecall(p, true)
	}
	return nil
}

// Plain list fits the bounded command buffer even at 8192 entries.
func (n Network) mergeDenials(from string, remaining map[netip.Addr]int) error {
	rows, e := n.run("ipset list "+from, "")
	_, members, ok := strings.Cut(rows, "Members:")
	if e != nil || !ok {
		return errors.New("history_snapshot")
	}
	capacity, limit := setBudget(from)
	for line := range strings.SplitSeq(members, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) != 3 || f[1] != "timeout" {
			return errors.New("history_snapshot")
		}
		addr, ae := netip.ParseAddr(f[0])
		ttl, te := strconv.Atoi(f[2])
		if ae != nil || !addr.Is4() || te != nil || ttl < 0 || ttl > limit {
			return errors.New("history_snapshot")
		}
		if ttl > remaining[addr] {
			remaining[addr] = ttl
		}
		if len(remaining) > capacity {
			return errSetFull
		}
	}
	return nil
}

// Only seed from a previously owned live selector. Never use history
// to restore a positive decision. Repeated answers from overlapping
// suffixes are expected, hence -exist on the denial set only.
func (n Network) restoreHistory(p Policy, i Inventory, seeds map[string]string, repair bool) error {
	seen := map[[2]string]bool{}
	if n.prior != nil && !repair {
		for _, m := range n.prior.Matches {
			if h := m.history(); slices.Contains(i.sets, h) {
				seen[[2]string{h, m.Set}] = true
			}
		}
	}
	for _, m := range p.Matches {
		h := m.history()
		key := [2]string{h, m.Set}
		if h == "" || seen[key] || n.prior == nil && !repair && slices.Contains(i.sets, h) {
			continue
		}
		if !slices.Contains(i.sets, m.Set) && seeds[m.Set] == "" {
			continue
		}
		if e := n.seed(m.Set, h); e != nil {
			return e
		}
		seen[key] = true
	}
	return nil
}

func (n Network) expansion(p Policy, owned Owners, i Inventory) map[string]string {
	sources := map[string]string{}
	if n.prior == nil {
		return sources
	}
	for _, old := range n.prior.Matches {
		if old.Set == "" || !slices.Contains(owned.Sets, old.Set) || !slices.Contains(i.sets, old.Set) {
			continue
		}
		for _, next := range p.Matches {
			if next.Target != old.Target || next.Set == "" || slices.Contains(i.sets, next.Set) {
				continue
			}
			if !slices.ContainsFunc(old.Domains, func(name string) bool {
				for suffix := name; suffix != ""; {
					if _, ok := slices.BinarySearch(next.Domains, suffix); ok {
						return false
					}
					_, suffix, _ = strings.Cut(suffix, ".")
				}
				return true
			}) {
				sources[next.Set] = old.Set
			}
		}
	}
	return sources
}

// Keep collecting fresh answers for the old suffixes while their sets
// are held for rollback. No parked set participates in packet decisions.
func (n Network) rawBindings(p Policy, parked []string) (string, error) {
	if len(parked) == 0 {
		return p.DNS, nil
	}
	var before Policy
	if n.prior != nil {
		before = *n.prior
	} else if n.backup != nil {
		var e error
		before, e = n.backup()
		if e != nil {
			return "", errors.New("rollback_dns")
		}
	}
	matches := slices.Clone(p.Matches)
	for _, set := range parked {
		j := slices.IndexFunc(before.Matches, func(m Match) bool { return m.Set == set })
		if j < 0 {
			return "", errors.New("rollback_dns")
		}
		prior := before.Matches[j]
		// Removed names belong only to the rollback cache, never refresh a denial.
		prior.Fallback = "wan"
		matches = append(matches, prior)
	}
	return dnsPlan(matches)
}

// Allocate before switching chains. Retire only objects from the saved ledger.
// On failure the caller reconciles against the last committed policy.
func (n Network) switchTo(p Policy, c Context) error {
	owned, e := loadOwners(n.journal)
	if e != nil {
		return e
	}
	want := p.owners()
	// A partial acquisition (including an interrupted seed) must first
	// be reconciled against rules.json. It cannot satisfy a new import.
	if n.prior != nil && !owned.describes(n.prior.owners()) {
		return errors.New("state_drift")
	}
	if !want.Firewall && !owned.Firewall && owned.Pending == "" && len(owned.Sets)+len(owned.Routes) == 0 {
		if e = n.inactive(); e != nil {
			return e
		}
		if e = n.dns("", false); e != nil {
			return e
		}
		if n.commit != nil {
			return n.commit("")
		}
		return nil
	}
	i, e := n.inventory(owned, want.Firewall)
	if e != nil {
		return e
	}
	changes, e := i.checkOwnership(&owned, want)
	if e != nil {
		return e
	}
	if n.prior != nil && (i.lostHistory(*n.prior) || n.reconcileRecall(*n.prior, false) != nil) {
		// Reconcile the previous policy before a migration can consume a
		// known-empty denial set. The caller runs the normal undo path.
		return errors.New("state_drift")
	}
	if n.commit != nil && len(i.full) != 0 {
		return errSetFull
	}
	seeds := n.expansion(p, owned, i)
	n.parkForRollback(&want, owned, i, seeds)
	bindings, e := n.dnsBindings(p, want.Parked)
	if e != nil {
		return e
	}
	// Include foreign and retiring sets in the target kernel budget.
	occupied := len(i.sets)
	for _, set := range want.Sets {
		if !slices.Contains(i.sets, set) {
			occupied++
		}
	}
	if occupied > 256 && occupied > len(i.sets) || len(owned.merge(want).Sets) > 4*maxRules {
		return errors.New("set_budget")
	}
	plan := p.firewall(c)
	if want.Firewall {
		for _, addr := range c.tunnelIPs {
			if !slices.Contains(want.ReplySlots, addr.dev) {
				want.ReplySlots = append(want.ReplySlots, addr.dev)
			}
		}
		want.Fingerprint = chainProof(plan)
		if i.matchesFirewall(want) {
			changes = ""
		}
	}

	if p.Config.CheckedDNS && len(p.History) > 0 && (!owned.Firewall || n.prior != nil && (!n.prior.Config.CheckedDNS || len(n.prior.History) == 0)) {
		// Install the empty receipt before acquiring any objects. A cold
		// repair after an interruption must not mistake it for a lost one.
		now, e := uptime()
		if e != nil {
			return errRecall
		}
		if _, e = readRecall(n.receiptPath(), now, true); e != nil {
			return e
		}
	}
	all := owned
	// A changed source, priority or policy can have identical sets, routes
	// and DNS. Revoke admission before the first write, even on repair, and
	// re-arm only in the final, post-commit journal after live readback.
	if all.Admitted != "" {
		all.Admitted = ""
		if e = all.save(n.journal); e != nil {
			return e
		}
	}
	if n.prior == nil && !all.Refill && i.lostHistory(p) {
		all.Refill = true
		if e = all.save(n.journal); e != nil {
			return e
		}
	}
	rebuildDNS, e := n.acquire(&all, i, want.Sets[:len(p.Sets)+len(p.History)], want.Routes, seeds)
	if e != nil {
		return e
	}
	if e = n.migrateHistory(p, i); e != nil {
		return e
	}
	if n.prior != nil {
		if e = n.restoreHistory(p, i, seeds, false); e != nil {
			return e
		}
		if e = n.retainMigrated(p); e != nil {
			return e
		}
	}
	if changes != "" {
		if e = n.replaceFirewall(&all, want, i.table, changes, plan); e != nil {
			return e
		}
	}
	// Keep the independently verified classifier active even if an
	// optional history reconstruction fails. Refill is cleared only in
	// the final journal, so a failed copy cannot masquerade as success.
	if n.prior == nil {
		if e = n.restoreHistory(p, i, seeds, all.Refill); e != nil {
			return e
		}
	}
	if e = n.reconcileRecall(p, true); e != nil {
		return e
	}
	if e = n.dns(bindings, rebuildDNS || owned.Refill); e != nil {
		return e
	}

	// Do not retire objects or learned addresses before persistence.
	if n.commit != nil {
		if e = n.readback(all, want, false); e != nil {
			return e
		}
		if e = n.reconcileRecall(p, false); e != nil {
			return e
		}
		if e = n.commit(bindings); e != nil {
			return e
		}
	}
	if e = n.retire(all, want, i); e != nil {
		return e
	}
	e = n.readback(all, want, true)
	if e == nil {
		e = n.reconcileRecall(p, false)
	}
	if e != nil && e != errSetFull {
		return e
	}
	// Do not arm DNS on an unsuccessful readback, even if a member
	// later expires. Another successful reconciliation is required.
	if e != nil {
		want.Admitted = ""
	}
	// A full set is still ours and must stay removable on a retry.
	if saveErr := want.save(n.journal); saveErr != nil {
		return saveErr
	}
	return e
}

// Header counts are not an address-level proof, but an empty history
// alongside a live selector is detectable without dumping DNS on idle checks.
func (i Inventory) lostHistory(p Policy) bool {
	for _, m := range p.Matches {
		if h := m.history(); h != "" && i.counts[h] == 0 && i.counts[m.Set] > 0 {
			return true
		}
	}
	return false
}

func (i Inventory) checkOwnership(owned *Owners, want Owners) (string, error) {
	// Recover an interrupted atomic restore only by matching the complete
	// ordered bodies and all anchored jumps. Names alone prove nothing.
	if owned.Pending != "" {
		if i.matchesFirewall(Owners{Firewall: true, Fingerprint: owned.Pending}) {
			owned.Firewall = true
			owned.Fingerprint = owned.Pending
		}
		owned.Pending = ""
	}
	changes, e := i.chains(owned.Firewall, want.Firewall)
	if e != nil {
		return "", e
	}
	for _, s := range want.Sets {
		if slices.Contains(i.sets, s) && !slices.Contains(owned.Sets, s) {
			return "", errors.New("set_in_use")
		}
	}
	if !i.safeBodies(*owned) {
		return "", errors.New("foreign_chain")
	}
	return changes, nil
}

func (n Network) parkForRollback(want *Owners, owned Owners, i Inventory, seeds map[string]string) {
	if n.commit == nil && want.Firewall && len(owned.Parked) > 0 && n.backup != nil {
		// A power interruption can leave previous.json one generation
		// ahead of rules.json. Never let a lost optional rollback cache
		// prevent restoration of the committed forwarding policy.
		previous, _ := n.backup()
		for _, s := range owned.Parked {
			if slices.Contains(previous.Sets, s) && slices.Contains(i.sets, s) && !slices.Contains(want.Sets, s) {
				want.Parked = append(want.Parked, s)
			}
		}
	} else {
		for _, s := range seeds {
			if !slices.Contains(want.Sets, s) && !slices.Contains(want.Parked, s) {
				want.Parked = append(want.Parked, s)
			}
		}
	}
	slices.Sort(want.Parked)
	want.Sets = append(slices.Clone(want.Sets), want.Parked...)
}

// Journal each acquisition only after its syscall succeeds. An ambiguous
// crash leaves a visible orphan, never an unproven ownership claim.
func (n Network) acquire(all *Owners, i Inventory, sets []string, routes []Route, seeds map[string]string) (bool, error) {
	var e error
	rebuildDNS := false
	for _, s := range sets {
		if slices.Contains(i.sets, s) {
			continue
		}
		rebuildDNS = true
		if _, e = n.run("ipset create "+s+" hash:ip family inet hashsize 64 "+setOptions(s), ""); e != nil {
			return false, e
		}
		*all = all.merge(Owners{Sets: []string{s}})
		if strings.HasPrefix(s, "x12h_") {
			all.Refill = true
		}
		if e = all.save(n.journal); e != nil {
			return false, e
		}
		if from := seeds[s]; from != "" {
			if err := n.seed(from, s); err != nil {
				return false, err
			}
		}
	}
	for _, r := range routes {
		if slices.Contains(i.routes, r) {
			continue
		}
		if _, e = n.run("ip -4 rule add "+r.args(), ""); e != nil {
			return false, e
		}
		*all = all.merge(Owners{Routes: []Route{r}})
		if e = all.save(n.journal); e != nil {
			return false, e
		}
	}
	return rebuildDNS, nil
}

func (n Network) replaceFirewall(all *Owners, want Owners, snapshot, changes, plan string) error {
	transaction := "*mangle\n" + changes + plan + "COMMIT\n"
	if _, e := n.run("iptables-restore --noflush --test", transaction); e != nil {
		return e
	}
	live, e := n.run("iptables -t mangle -S", "")
	if e != nil || live != snapshot {
		return errors.New("firewall_changed")
	}
	if want.Firewall {
		all.Pending = want.Fingerprint
		for _, dev := range want.ReplySlots {
			if !slices.Contains(all.ReplySlots, dev) {
				all.ReplySlots = append(all.ReplySlots, dev)
			}
		}
		if e = all.save(n.journal); e != nil {
			return e
		}
	}
	if _, e = n.run("iptables-restore --noflush", transaction); e != nil {
		// A reported creation failure cannot confer ownership of a
		// competing creator's objects.
		if !all.Firewall {
			all.Pending = ""
			if err := all.save(n.journal); err != nil {
				return err
			}
		}
		return e
	}
	all.Pending = ""
	all.Firewall, all.Fingerprint = want.Firewall, want.Fingerprint
	if e = all.save(n.journal); e != nil {
		return e
	}
	table, e := n.run("iptables -t mangle -S", "")
	if e != nil || !(Inventory{table: table}).matchesFirewall(want) {
		return errors.New("firewall_readback")
	}
	return nil
}

func (n Network) retire(all, want Owners, i Inventory) error {
	// DNS restart and persistence can take seconds. Before any destructive
	// retirement, revalidate old objects under the ownership journal. Never
	// delete an object missing from the original sample that appeared later.
	if len(all.Sets) == len(want.Sets) && len(all.Routes) == len(want.Routes) {
		return nil
	}
	live, err := n.inventory(all, want.Firewall)
	if err != nil {
		return err
	}
	if !live.matchesFirewall(want) {
		return errors.New("firewall_readback")
	}
	for _, r := range i.routes {
		if slices.Contains(live.routes, r) && !slices.Contains(want.Routes, r) {
			if _, e := n.run("ip -4 rule del "+r.args(), ""); e != nil {
				return e
			}
		}
	}
	for _, s := range all.Sets {
		if slices.Contains(i.sets, s) && slices.Contains(live.sets, s) && !slices.Contains(want.Sets, s) {
			if _, e := n.run("ipset destroy "+s, ""); e != nil {
				return e
			}
		}
	}
	return nil
}

// A service restart may have replaced kernel state after the first read.
// Before commit we need a live superset. Only after cleanup can we require
// exact membership and publish the smaller journal.
func (n Network) readback(all, want Owners, final bool) error {
	actual, e := n.inventory(all, want.Firewall)
	if e != nil {
		return e
	}
	if !actual.matchesFirewall(want) {
		return errors.New("firewall_readback")
	}
	if final && !want.Firewall {
		if e = actual.clean(); e != nil {
			return e
		}
	}
	for _, r := range all.Routes {
		needed := slices.Contains(want.Routes, r)
		if (needed || final) && slices.Contains(actual.routes, r) != needed {
			return errors.New("route_readback")
		}
	}
	for _, s := range all.Sets {
		needed := slices.Contains(want.Sets, s)
		if (needed || final) && slices.Contains(actual.sets, s) != needed {
			return errors.New("set_readback")
		}
	}
	// A retiring set may have filled since the initial inventory. Do not
	// discard the previous policy on that evidence. Explicit disable and
	// uninstall skip the pre-commit readback and only verify after cleanup.
	if len(actual.full) > 0 {
		return errSetFull
	}
	return nil
}

func (a Owners) describes(want Owners) bool {
	return a.Admitted == want.Admitted && !a.Refill && a.Pending == "" && a.Firewall == want.Firewall &&
		slices.Equal(a.Sets, append(slices.Clone(want.Sets), a.Parked...)) && slices.Equal(a.Routes, want.Routes)
}

// Verify without changing the network or accepting the last UI receipt as proof.
func (n Network) verify(p Policy, c Context) error {
	a, err := loadOwners(n.journal)
	if err != nil {
		return err
	}
	want := p.owners()
	if !a.describes(want) {
		return errors.New("state_drift")
	}
	if !a.Firewall {
		return n.inactive()
	}
	i, err := n.inventory(a, true)
	if err != nil {
		return err
	}
	if _, err = i.chains(true, true); err != nil {
		return err
	}
	if len(i.full) > 0 {
		return errSetFull
	}
	if i.lostHistory(p) || !i.matchesFirewall(a) || chainProof(p.firewall(c)) != a.Fingerprint || len(i.routes) != len(a.Routes) {
		return errors.New("state_drift")
	}
	for _, name := range a.Sets {
		if !slices.Contains(i.sets, name) {
			return errors.New("state_drift")
		}
	}
	return n.reconcileRecall(p, false)
}
