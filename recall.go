package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// A bounded, per-boot copy of negative scope memberships, never an
// address book, positive selector, DNS cache, or source of VPN authority.
// h.ram lives on tmpfs. The checksum detects damage, not malicious root.
const recallFile = "dns-denials"
const recallMax = 16384
const recallLifetime = 14300
const recallRecord = 20 // history selector ID, IPv4, monotonic expiry

var errRecall = errors.New("dns_recovery")

type holdKey struct {
	id [8]byte
	ip netip.Addr
}
type recall map[holdKey]int64

func (n Network) receiptPath() string { return filepath.Join(filepath.Dir(n.journal), recallFile) }

func (r recall) save(path string) error {
	if len(r) > recallMax {
		return errRecall
	}
	b := make([]byte, 0, len(r)*recallRecord+32)
	for k, until := range r {
		b = append(b, k.id[:]...)
		b = append(b, k.ip.AsSlice()...)
		b = binary.BigEndian.AppendUint64(b, uint64(until))
	}
	sum := sha256.Sum256(b)
	return atomicWrite(path, append(b, sum[:]...), 0600)
}

func readRecall(path string, now int64, initial bool) (recall, error) {
	b, e := readLimit(path, recallRecord*recallMax+32)
	if initial && os.IsNotExist(e) {
		r := make(recall)
		return r, r.save(path)
	}
	if e != nil || len(b) < 32 || (len(b)-32)%recallRecord != 0 {
		return nil, errRecall
	}
	body := b[:len(b)-32]
	sum := sha256.Sum256(body)
	if !bytes.Equal(sum[:], b[len(body):]) {
		return nil, errRecall
	}
	r := make(recall, len(body)/recallRecord)
	for len(body) > 0 {
		k := holdKey{[8]byte(body), netip.AddrFrom4([4]byte(body[8:]))}
		expires := int64(binary.BigEndian.Uint64(body[12:]))
		if expires <= 0 || expires > now+recallLifetime || r[k] != 0 {
			return nil, errRecall
		}
		r[k] = expires
		body = body[recallRecord:]
	}
	for k, expires := range r {
		if expires <= now {
			delete(r, k)
		}
	}
	return r, nil
}

// The live denial must have at least 14340s left when read. Leave
// additional margin for admission. Suppress writes on quick repeats.
func (n Network) remember(plan gatePlan) error {
	now, e := uptime()
	if e != nil {
		return errRecall
	}
	path := n.receiptPath()
	var r recall
	changed := false
	for set, ips := range plan {
		if !strings.HasPrefix(set, "x12h_") {
			continue
		}
		if r == nil {
			r, e = readRecall(path, now, false)
			if e != nil {
				return e
			}
		}
		var id [8]byte
		if !validSet.MatchString(set) {
			return errRecall
		}
		if _, e = hex.Decode(id[:], []byte(set[5:])); e != nil {
			return errRecall
		}
		for ip := range ips {
			k := holdKey{id, ip}
			if r[k] < now+recallLifetime-60 {
				r[k] = now + recallLifetime
				changed = true
			}
		}
	}
	if changed {
		return r.save(path)
	}
	return nil
}

func (r recall) bySet() map[string]map[netip.Addr]int64 {
	wanted := map[string]map[netip.Addr]int64{}
	for k, expires := range r {
		name := "x12h_" + hex.EncodeToString(k.id[:])
		if wanted[name] == nil {
			wanted[name] = make(map[netip.Addr]int64)
		}
		wanted[name][k.ip] = expires
	}
	return wanted
}

// Compare the actual migration snapshot to the verified lower bound.
// A concurrent flush must not be interpreted as expiry. Another source
// may already have contributed an equal or longer denial to this set.
func coversDenials(live map[netip.Addr]int, expected map[netip.Addr]int64, now int64, slack int) bool {
	for ip, expires := range expected {
		ttl := int(expires - now)
		if ttl > 0 && (live[ip] == 0 || live[ip]+slack < ttl) {
			return false
		}
	}
	return true
}

// Match exact denial-set identities only. A retired scope cannot be
// converted to a new policy, a different client or a positive decision.
// Restore only missing/short members. Never extend time on each sync.
func (n Network) reconcileRecall(p Policy, repair bool) error {
	if !p.Config.CheckedDNS || len(p.History) == 0 {
		return nil
	}
	now, e := uptime()
	if e != nil {
		return errRecall
	}
	r, e := readRecall(n.receiptPath(), now, false)
	if e != nil {
		return e
	}
	wanted := r.bySet()
	for _, hist := range p.History {
		set := hist.Set
		targets := wanted[set]
		if len(targets) == 0 {
			continue
		}
		live := map[netip.Addr]int{}
		if n.mergeDenials(set, live) != nil {
			return errRecall
		}
		now, e = uptime()
		if e != nil {
			return errRecall
		}
		var commands strings.Builder
		for ip, expires := range targets {
			ttl := int(expires - now)
			if ttl <= 0 || live[ip] > 0 && live[ip]+1 >= ttl {
				continue
			}
			if !repair {
				return errRecall
			}
			fmt.Fprintf(&commands, "add %s %s timeout %d\n", set, ip, ttl)
		}
		if commands.Len() == 0 {
			continue
		}
		if _, e = n.run("ipset -exist restore", commands.String()); e != nil {
			return errRecall
		}
		live = map[netip.Addr]int{}
		if n.mergeDenials(set, live) != nil {
			return errRecall
		}
		now, e = uptime()
		if e != nil {
			return errRecall
		}
		if !coversDenials(live, targets, now, 2) {
			return errRecall
		}
	}
	return nil
}

// A changed rule can move denials to another source or suffix scope.
// Copy only the live result of the normal migration, not unverified IPs
// from the prior receipt. Keep the old scopes available for rollback.
func (n Network) retainMigrated(p Policy) error {
	if !p.Config.CheckedDNS || len(p.History) == 0 || n.prior == nil {
		return nil
	}
	now, e := uptime()
	if e != nil {
		return errRecall
	}
	r, e := readRecall(n.receiptPath(), now, false)
	if e != nil {
		return e
	}
	changed := false
	for _, h := range p.History {
		if n.prior.Config.CheckedDNS && slices.ContainsFunc(n.prior.History, func(old historySet) bool { return old.Set == h.Set }) {
			continue
		}
		now, e = uptime()
		if e != nil {
			return errRecall
		}
		live := map[netip.Addr]int{}
		if n.mergeDenials(h.Set, live) != nil {
			return errRecall
		}
		added, err := r.include(h.Set, live, now)
		if err != nil {
			return err
		}
		changed = changed || added
	}
	if changed {
		return r.save(n.receiptPath())
	}
	return nil
}

// Keep the expected negative memberships before attempting a migration.
// A successful restore alone is insufficient proof of the writes.
func (r recall) include(set string, members map[netip.Addr]int, start int64) (bool, error) {
	changed := false
	var id [8]byte
	if _, e := hex.Decode(id[:], []byte(set[5:])); e != nil {
		return false, errRecall
	}
	for ip, ttl := range members {
		k := holdKey{id, ip}
		expires := start + int64(min(ttl, recallLifetime))
		if expires > r[k] {
			r[k] = expires
			changed = true
		}
		if len(r) > recallMax {
			return false, errRecall
		}
	}
	return changed, nil
}
