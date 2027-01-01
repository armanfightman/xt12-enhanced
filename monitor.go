package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The grant is volatile, scoped to one policy and its active backup pairs.
// No provider, DNS query or check target is built into the product.
const monitorFile = "monitor.json"
const probeInterval = 4 // seconds, bound bursts of concurrent network hooks
const probeExpiry = 300 // more than two ordinary 120 s scheduler intervals

type observation struct {
	Peer     string
	Path     string `json:",omitempty"`
	Good     int
	Miss     int
	Decision string
}

type monitor struct {
	Revision string
	Session  string `json:",omitempty"`
	Targets  [2]netip.AddrPort
	Last     int64
	Slots    map[string]observation
}

func (o observation) result(ok bool) observation {
	if ok {
		o.Good = min(o.Good+1, 2)
		o.Miss = 0
		if o.Good >= 2 {
			o.Decision = "up"
		}
	} else {
		o.Miss = min(o.Miss+1, 3)
		o.Good = 0
		if o.Miss >= 3 {
			o.Decision = "down"
		}
	}
	return o
}

// Reject even well-formed RAM records that the state machine cannot produce.
func (o observation) valid() bool {
	if o.Good < 0 || o.Good > 2 || o.Miss < 0 || o.Miss > 3 || o.Good != 0 && o.Miss != 0 {
		return false
	}
	switch o.Decision {
	case "":
		return o.Good < 2 && o.Miss < 3
	case "up":
		return o.Miss < 3 && o.Good+o.Miss > 0
	case "down":
		return o.Good < 2 && o.Good+o.Miss > 0
	}
	return false
}

func (o observation) state() string {
	if o.Decision != "" {
		return o.Decision
	}
	return "pending"
}

func targets(input string) ([2]netip.AddrPort, error) {
	var out [2]netip.AddrPort
	parts := strings.Fields(input)
	invalid := errors.New("probe_targets")
	if len(parts) != 2 {
		return out, invalid
	}
	for i, s := range parts {
		a, err := netip.ParseAddrPort(s)
		if err != nil || !a.Addr().Is4() || (a.Port() != 80 && a.Port() != 443) || a.String() != s {
			return out, invalid
		}
		if _, err = destination(a.Addr().String()); err != nil {
			return out, invalid
		}
		out[i] = a
	}
	if out[0].Addr() == out[1].Addr() {
		return out, invalid
	}
	return out, nil
}

func (p Policy) monitored() map[string]observation {
	slots := map[string]observation{}
	for _, m := range p.Matches {
		if m.Backup != "" {
			slots[m.Via] = observation{}
			slots[m.Backup] = observation{}
		}
	}
	return slots
}

func pendingLinks(p Policy, links Links) {
	for dev := range p.monitored() {
		l := links[dev]
		l.Probe = "pending"
		links[dev] = l
	}
}

// Only hashes leave the inventory. The grant pins the peer, while a changed
// endpoint, interface index or local address requires fresh delivery evidence.
type probePath struct{ peer, path string }

func validWGPeer(s string) bool {
	if len(s) != 44 || s[43] != '=' {
		return false
	}
	var key [32]byte
	n, err := base64.StdEncoding.Strict().Decode(key[:], []byte(s))
	return err == nil && n == len(key) && key != [32]byte{}
}

func (h Host) probePaths(slots map[string]observation) map[string]probePath {
	// A gateway or active WAN change can leave both interfaces and all
	// their addresses intact. Expect the same single default as inspect.
	routes, err := h.run("ip -4 route show table main", "")
	if err != nil {
		return nil
	}
	var uplink, route string
	for line := range strings.SplitSeq(routes, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "default" {
			continue
		}
		i := slices.Index(f, "dev")
		if uplink != "" || i < 0 || i+1 >= len(f) || !wanDevice.MatchString(f[i+1]) || slices.Contains(f, "linkdown") || slices.Contains(f, "nexthop") {
			return nil
		}
		uplink, route = f[i+1], strings.Join(f, " ")
	}
	if uplink == "" {
		return nil
	}
	list, err := h.run("ip -4 -o addr show", "")
	if err != nil {
		return nil
	}
	var wan []string
	addresses := make(map[string][]string)
	for line := range strings.SplitSeq(list, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		dev, _, _ := strings.Cut(f[1], "@")
		_, monitored := slots[dev]
		if !monitored && dev != uplink {
			continue
		}
		if len(f) < 4 || f[2] != "inet" {
			return nil
		}
		index, err := strconv.Atoi(strings.TrimSuffix(f[0], ":"))
		prefix, parseErr := netip.ParsePrefix(f[3])
		if err != nil || index <= 0 || parseErr != nil || !prefix.Addr().Is4() {
			return nil
		}
		ip := strings.Join(f[:4], " ")
		if monitored {
			addresses[dev] = append(addresses[dev], ip)
		} else {
			wan = append(wan, ip)
		}
	}
	slices.Sort(wan)
	// "all endpoints" includes only the device, public peer and numeric
	// endpoint. Never request a dump, which would contain private keys.
	rows, err := h.run("wg show all endpoints", "")
	if err != nil {
		return nil
	}
	paths := make(map[string]probePath)
	for row := range strings.SplitSeq(rows, "\n") {
		f := strings.Fields(row)
		if len(f) == 0 || len(addresses[f[0]]) == 0 {
			continue
		}
		dev := f[0]
		_, duplicate := paths[dev]
		paths[dev] = probePath{}
		if duplicate || len(f) != 3 || !validWGPeer(f[1]) {
			continue
		}
		endpoint, parseErr := netip.ParseAddrPort(f[2])
		if parseErr != nil || endpoint.Port() == 0 {
			continue
		}
		slices.Sort(addresses[dev])
		path := f[2] + "\n" + strings.Join(addresses[dev], "\n") + "\n" + route + "\n" + strings.Join(wan, "\n")
		paths[dev] = probePath{
			peer: fmt.Sprintf("%x", sha256.Sum256([]byte(f[1]))),
			path: fmt.Sprintf("%x", sha256.Sum256([]byte(path))),
		}
	}
	return paths
}

func (h Host) setMonitor(input []byte) error {
	if strings.TrimSpace(string(input)) == "off" {
		if err := deleteKnown(h.ram, monitorFile); err != nil {
			return err
		}
		return h.apply("sync")
	}
	addr, err := targets(string(input))
	if err != nil {
		return err
	}
	if _, err = os.Lstat(filepath.Join(h.home, "disabled")); !os.IsNotExist(err) {
		return errors.New("disabled")
	}
	p, err := h.stored("rules.json")
	if err != nil {
		return errors.New("stored_config")
	}
	slots := p.monitored()
	if len(slots) == 0 {
		return errors.New("no_backup_pair")
	}
	links := h.links()
	if _, err = h.inspect(p, links); err != nil {
		return err
	}
	paths := h.probePaths(slots)
	for dev := range slots {
		if !links[dev].Ready || paths[dev].peer == "" || labSlot(dev) {
			return errors.New("probe_link")
		}
		slots[dev] = observation{Peer: paths[dev].peer, Path: paths[dev].path}
	}
	session := make([]byte, 16)
	if _, err = rand.Read(session); err != nil {
		return errors.New("probe_random")
	}
	m := monitor{Revision: revision(p), Session: hex.EncodeToString(session), Targets: addr, Slots: slots}
	if err = m.save(h); err == nil {
		err = h.apply("sync")
	}
	if err != nil {
		// Do not allow a denied or partially acknowledged enable to start
		// new probes later. Restore the unmonitored choice when possible.
		if cleanup := deleteKnown(h.ram, monitorFile); cleanup != nil {
			return errors.Join(err, cleanup)
		}
		return errors.Join(err, h.apply("sync"))
	}
	return nil
}

func (m monitor) save(h Host) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(h.ram, monitorFile), b, 0600)
}

var errMonitorRevoked = errors.New("monitor_revoked")

// The session changes on every explicit grant, including an otherwise
// identical replacement. A running loop cannot inherit a later grant.
func (h Host) monitorRecord(expected string) (monitor, error) {
	var m monitor
	var b []byte
	var err error
	// The loop reads outside the transaction lock to schedule its next
	// attempt. A concurrent sync may atomically replace the snapshot between
	// Lstat and Open; retry that benign race without following unsafe files.
	for range 3 {
		b, err = readLimit(filepath.Join(h.ram, monitorFile), 4096)
		if err == nil || err.Error() != "file_changed" {
			break
		}
	}
	if os.IsNotExist(err) {
		return m, errMonitorRevoked
	}
	if err != nil || json.Unmarshal(b, &m) != nil || !tokenPattern.MatchString(m.Session) {
		return m, errors.New("probe_state")
	}
	if expected != "" && m.Session != expected {
		return m, errMonitorRevoked
	}
	return m, nil
}

// Called under the same lock as sync, after the normal host checks. This
// closes the race between revocation and sampling by the foreground loop.
func (h Host) requireMonitor(session string) error {
	m, err := h.monitorRecord(session)
	if err != nil {
		return err
	}
	if _, err = os.Lstat(filepath.Join(h.home, "disabled")); err == nil {
		return errMonitorRevoked
	} else if !os.IsNotExist(err) {
		return errors.New("probe_state")
	}
	p, err := h.stored("rules.json")
	if err != nil {
		return errors.New("stored_config")
	}
	if m.Revision != revision(p) {
		return errMonitorRevoked
	}
	return nil
}

func monitorDelay(last, now int64) (time.Duration, error) {
	if last < 0 || now < last {
		return 0, errors.New("probe_clock")
	}
	// An event can coalesce a sync before it samples. Avoid a tight loop in
	// that case while allowing the existing sync to finish and publish Last.
	remaining := int64(probeInterval) - (now - last)
	if last == 0 || remaining < 1 {
		remaining = 1
	}
	return time.Duration(remaining) * time.Second, nil
}

func (h Host) monitorPause(session string) (time.Duration, error) {
	m, err := h.monitorRecord(session)
	if err != nil {
		return 0, err
	}
	now, err := uptime()
	if err != nil {
		return 0, errors.New("probe_clock")
	}
	return monitorDelay(m.Last, now)
}

// The runner does not own firewall state. It invokes only the existing
// transaction, stops on any error, and never starts another in parallel.
func monitorLoop(ctx context.Context, session string, sync func(string) error, pause func(string) (time.Duration, error), wait func(context.Context, time.Duration) error) error {
	for {
		if ctx.Err() != nil {
			return nil
		}
		if err := sync(session); err != nil {
			if errors.Is(err, errMonitorRevoked) {
				return nil
			}
			return err
		}
		if ctx.Err() != nil {
			return nil
		}
		delay, err := pause(session)
		if errors.Is(err, errMonitorRevoked) {
			return nil
		}
		if err != nil {
			return err
		}
		if err = wait(ctx, delay); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
	}
}

func waitMonitor(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type probeTCP func(string, netip.AddrPort) (bool, error)

// Only the bound connects run concurrently, at most one per authorized slot.
// Always join the complete batch before reading the next inventory, advancing
// evidence, returning an error or releasing the transaction lock.
func probeBatch(devices []string, target netip.AddrPort, dial probeTCP) (map[string]bool, error) {
	type outcome struct {
		dev string
		ok  bool
		err error
	}
	done := make(chan outcome, len(devices))
	for _, dev := range devices {
		go func() {
			ok, err := dial(dev, target)
			done <- outcome{dev, ok, err}
		}()
	}
	results := make(map[string]bool)
	var failure error
	for range devices {
		r := <-done
		results[r.dev] = r.ok
		if failure == nil {
			failure = r.err
		}
	}
	return results, failure
}

// Called only under the router transaction lock. Non-sync readers never
// initiate traffic or advance the evidence for a failover.
func (h Host) probes(p Policy, links Links, sample bool) error {
	_, err := h.collectProbes(p, links, sample, boundTCP, uptime)
	return err
}

// A successful round returns the exact preflight used to authorize the
// connects. Its links share the map receiving the new observations.
func (h Host) collectProbes(p Policy, links Links, sample bool, dial probeTCP, clock func() (int64, error)) (Context, error) {
	var preflight Context
	b, err := readLimit(filepath.Join(h.ram, monitorFile), 4096)
	if os.IsNotExist(err) {
		return Context{}, nil
	}
	var m monitor
	if err != nil || json.Unmarshal(b, &m) != nil {
		return Context{}, errors.New("probe_state")
	}
	if m.Revision != revision(p) {
		return Context{}, nil
	}
	now, err := clock()
	if err != nil {
		return Context{}, errors.New("probe_clock")
	}
	slots := p.monitored()
	if _, err = targets(m.Targets[0].String() + " " + m.Targets[1].String()); err != nil || m.Session != "" && !tokenPattern.MatchString(m.Session) || len(slots) == 0 || len(slots) != len(m.Slots) || m.Last < 0 || now < m.Last {
		return Context{}, errors.New("probe_state")
	}
	for dev := range slots {
		o, ok := m.Slots[dev]
		if !ok || len(o.Peer) != 64 || o.Path != "" && len(o.Path) != 64 || !o.valid() || labSlot(dev) {
			return Context{}, errors.New("probe_state")
		}
	}
	refresh := sample && (m.Last == 0 || now-m.Last >= probeInterval)
	// A failed transaction must not leave the previous result reusable by a
	// later hook. Never adopt a replacement peer as part of invalidation.
	invalidate := func(problem error) error {
		for dev, o := range m.Slots {
			m.Slots[dev] = observation{Peer: o.Peer}
		}
		return errors.Join(problem, m.save(h))
	}
	if refresh {
		if preflight, err = h.inspect(p, links); err != nil {
			return Context{}, invalidate(err)
		}
	}
	paths := h.probePaths(m.Slots)
	var devices []string
	invalidated := false
	for dev, o := range m.Slots {
		path := paths[dev]
		if !links[dev].Ready || path.peer != o.Peer {
			o = observation{Peer: o.Peer}
		} else {
			if m.Last == 0 || now-m.Last > probeExpiry || o.Path != path.path {
				o = observation{Peer: o.Peer, Path: path.path}
			}
			if refresh {
				devices = append(devices, dev)
			}
		}
		invalidated = invalidated || m.Slots[dev] != o
		m.Slots[dev] = o
	}
	results := make(map[string]bool)
	for _, target := range m.Targets {
		if len(devices) == 0 {
			break
		}
		batch, err := probeBatch(devices, target, dial)
		if err != nil {
			return Context{}, invalidate(err)
		}
		// Native edits are not serialized by the Core lock. Recheck even
		// first-target successes while other slots retry the second target.
		after := h.probePaths(m.Slots)
		devices = devices[:0]
		for dev, o := range m.Slots {
			if after[dev] != paths[dev] {
				m.Slots[dev] = observation{Peer: o.Peer}
				delete(results, dev)
			} else if ok, tried := batch[dev]; tried {
				results[dev] = ok
				if !ok {
					devices = append(devices, dev)
				}
			}
		}
	}
	if refresh {
		end, err := clock()
		if err != nil || end < now || end-now > probeExpiry {
			return Context{}, invalidate(errors.New("probe_clock"))
		}
		for dev, ok := range results {
			o := m.Slots[dev]
			if end-m.Last > probeExpiry {
				o = observation{Peer: o.Peer, Path: o.Path}
			}
			m.Slots[dev] = o.result(ok)
		}
		m.Last = end
	}
	for dev, o := range m.Slots {
		l := links[dev]
		l.Probe = o.state()
		links[dev] = l
	}
	// Even a final verification or a coalesced hook can observe a brief
	// loss. Persist invalidation under the same lock without moving Last.
	if refresh || invalidated {
		if err := m.save(h); err != nil {
			return Context{}, err
		}
	}
	return preflight, nil
}
