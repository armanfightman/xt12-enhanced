package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const version = "0.1.0-lab.12"
const emptyJSON = `{"version":1,"groups":[],"rules":[]}`
const stateName = "xt12e-status.json"

var tokenPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

type Status struct {
	Owner            string `json:"owner"`
	Version          string `json:"version"`
	Time             int64  `json:"time"`
	Config           Config `json:"config"`
	Links            Links  `json:"links"`
	Token            string `json:"token"`
	Revision         string `json:"revision"`
	Receipt          string `json:"receipt"`
	Error            string `json:"error"`
	Write            bool   `json:"write"`
	Verified         bool   `json:"verified"`
	Previous         bool   `json:"previous"`
	PreviousRevision string `json:"previousRevision,omitempty"`
	Route            string `json:"route,omitempty"`
}

func (h Host) status() (s Status) {
	b, e := readLimit(filepath.Join(h.ram, stateName), 64<<10)
	if e == nil && json.Unmarshal(b, &s) == nil && s.Owner == "xt12e-v1" && tokenPattern.MatchString(s.Token) {
		return s
	}
	return Status{}
}

// The static ASP can only see this allowlist. Only an authenticated
// administrator command can read the full, private receipt from RAM.
type publicStatus struct {
	Owner    string `json:"owner"`
	Version  string `json:"version"`
	Time     int64  `json:"time"`
	Verified bool   `json:"verified"`
}

func (h Host) statusSafe() bool {
	b, err := readLimit(filepath.Join(h.web, stateName), 64<<10)
	if os.IsNotExist(err) {
		return true
	}
	var s Status
	if err != nil || json.Unmarshal(b, &s) != nil {
		return false
	}
	// The second case permits migration of a lab.5 snapshot in place.
	return s.Owner == "xt12e-public-v1" || s.Owner == "xt12e-v1" && tokenPattern.MatchString(s.Token)
}

func (h Host) clearStatus() error {
	err := deleteKnown(h.ram, stateName)
	if !h.statusSafe() {
		return errors.Join(err, errors.New("status_conflict"))
	}
	return errors.Join(err, deleteKnown(h.web, stateName))
}

func rawPolicy(p Policy) []byte { b, _ := json.Marshal(p.Config); return b }
func revision(p Policy) string {
	digest := sha256.Sum256(rawPolicy(p))
	return hex.EncodeToString(digest[:16])
}

func (h Host) stored(name string) (Policy, error) {
	b, e := readLimit(filepath.Join(h.home, name), maxConfig)
	if e != nil {
		return Policy{}, e
	}
	return parse(b)
}
func (h Host) publish(p Policy, links Links, receipt string, problem error, route ...string) (result error) {
	// Never serve a previous success after the current snapshot failed.
	published := false
	defer func() {
		if !published {
			result = errors.Join(result, deleteKnown(h.ram, stateName))
		}
	}()
	nonce := make([]byte, 16)
	if _, e := rand.Read(nonce); e != nil {
		return e
	}
	if !h.statusSafe() {
		return errors.New("status_conflict")
	}
	s := Status{Owner: "xt12e-v1", Version: version, Time: time.Now().Unix(), Config: p.Config, Links: links, Token: hex.EncodeToString(nonce), Revision: revision(p), Receipt: receipt, Write: h.webWriter()}
	if prev, err := h.stored("previous.json"); err == nil {
		s.PreviousRevision = revision(prev)
		s.Previous = s.PreviousRevision != s.Revision
	}
	if problem != nil {
		s.Error = problem.Error()
		if s.Error == "stored_config" || strings.HasPrefix(s.Error, "firmware") || s.Error == "addons_disabled" {
			s.Write = false
		}
		if strings.ContainsAny(s.Error, " /\\:") {
			s.Error = "storage"
		}
	} else {
		s.Verified = true
		if len(route) == 1 {
			s.Route = route[0]
		}
	}
	b, e := json.Marshal(s)
	if e != nil {
		return e
	}
	summary, _ := json.Marshal(publicStatus{"xt12e-public-v1", version, s.Time, s.Verified})
	e = atomicWrite(filepath.Join(h.web, stateName), summary, 0600)
	if e != nil {
		return e
	}
	if e = atomicWrite(filepath.Join(h.ram, stateName), b, 0600); e != nil {
		return e
	}
	published = true
	return problem
}

func (h Host) apply(mode string) error { return h.applyInput(mode, nil) }

func (h Host) verify(p Policy, links Links) (Context, error) {
	c, err := h.inspect(p, links)
	if err != nil {
		return c, err
	}
	n := h.network()
	if err = n.verify(p, c); err != nil {
		return c, err
	}
	return c, h.verifyBindings(p)
}

func (h Host) verifyBindings(p Policy) error {
	n := h.network()
	a, e := loadOwners(n.journal)
	if e != nil {
		return e
	}
	if !a.describes(p.owners()) {
		return errors.New("state_drift")
	}
	d, e := n.dnsBindings(p, a.Parked)
	if e != nil {
		return e
	}
	return h.verifyDNS(d)
}

func (h Host) applyInput(mode string, input []byte) error {
	return h.transition(mode, input, "", "")
}

func (h Host) transition(mode string, input []byte, receipt, expected string) error {
	marker := filepath.Join(h.home, "disabled")
	if mode == "disable" {
		if err := deleteKnown(h.ram, monitorFile); err != nil {
			return err
		}
		if err := h.webMode(false); err != nil {
			return err
		}
		if err := atomicWrite(marker, []byte(owner), 0600); err != nil {
			return err
		}
	}
	_, statErr := os.Lstat(marker)
	if statErr != nil && !os.IsNotExist(statErr) {
		return statErr
	}
	paused := statErr == nil
	old, e := h.stored("rules.json")
	if receipt != "" && (paused || e != nil || revision(old) != expected) {
		return errors.New("stale")
	}
	if paused && mode != "enable" && mode != "check" {
		if err := h.removePolicy(); err != nil {
			return h.publish(old, Links{}, "", err)
		}
	}
	if e != nil {
		empty, _ := parse([]byte(emptyJSON))
		return h.publish(empty, Links{}, "", errors.New("stored_config"))
	}
	links := h.links()
	if paused && mode != "enable" {
		if mode == "check" {
			if _, err := h.verify(Policy{}, links); err != nil {
				return h.publish(old, links, "", err)
			}
		}
		// Cron and check must leave the hand-off to older installers clean.
		if err := h.clearStatus(); err != nil {
			return err
		}
		switch mode {
		case "check", "sync", "disable":
			return nil
		default:
			return errors.New("disabled")
		}
	}
	candidate := old
	if mode == "check" {
		if e = h.probes(old, links, false); e != nil {
			return h.publish(old, links, "", e)
		}
		_, e = h.verify(old, links)
		return h.publish(old, links, "", e)
	}
	if mode == "import-lab" || mode == "save" {
		candidate, e = parse(input)
	} else if mode == "rollback" {
		candidate, e = h.stored("previous.json")
		if receipt != "" && (e != nil || revision(candidate) != h.status().PreviousRevision) {
			return errors.New("stale")
		}
	}
	if e != nil {
		return h.publish(old, links, receipt, e)
	}
	c, probeErr := h.collectProbes(candidate, links, mode == "sync", boundTCP, uptime)
	if probeErr != nil {
		if mode != "sync" {
			return h.publish(old, links, receipt, probeErr)
		}
		// A probe error must not prevent restoration of the firewall.
		pendingLinks(candidate, links)
	}
	// A completed probe round already inspected the profile. Reuse it only
	// to verify an unchanged plan. Confirm live state before reporting success.
	sampled := c.Links != nil && probeErr == nil
	if !sampled {
		c, e = h.inspect(candidate, links)
		if e != nil {
			return h.publish(old, links, receipt, e)
		}
	}
	n := h.network()
	changed := !bytes.Equal(rawPolicy(old), rawPolicy(candidate))
	committed := false
	// Re-sample mutable preconditions before committing or reporting success.
	confirm := func() error {
		if err := h.compatible(); err != nil {
			return err
		}
		fresh := h.links()
		if probeErr != nil {
			pendingLinks(candidate, fresh)
		} else if err := h.probes(candidate, fresh, false); err != nil {
			return err
		}
		live, err := h.inspect(candidate, fresh)
		if err != nil {
			return err
		}
		if live.LAN != c.LAN || live.WAN != c.WAN || candidate.firewall(live) != candidate.firewall(c) {
			return errors.New("system_changed")
		}
		links = fresh
		return nil
	}
	// No journal rewrite, second inventory or DNS restart on a match.
	// Keep the final sample even on this fast path: events may arrive
	// between reading the configured routes and verifying the live plan.
	if mode == "sync" && n.verify(old, c) == nil && h.verifyBindings(old) == nil {
		e = confirm()
		if current, err := h.stored("rules.json"); err != nil || revision(current) != revision(old) {
			e = errors.New("stored_changed")
		}
		if e == nil {
			e = probeErr
		}
		return h.publish(old, links, "", e)
	}
	if sampled {
		// The verification failed. Never alter the network using the
		// snapshot from before the TCP connects.
		c, e = h.inspect(candidate, links)
		if e != nil {
			return h.publish(old, links, receipt, e)
		}
	}
	if changed {
		n.prior = &old
		n.commit = func(d string) error {
			if err := confirm(); err != nil {
				return err
			}
			if err := h.verifyDNS(d); err != nil {
				return err
			}
			current, err := h.stored("rules.json")
			if err != nil || revision(current) != revision(old) {
				return errors.New("stored_changed")
			}
			if err := atomicWrite(filepath.Join(h.home, "previous.json"), rawPolicy(old), 0600); err != nil {
				return err
			}
			if err := atomicWrite(filepath.Join(h.home, "rules.json"), rawPolicy(candidate), 0600); err != nil {
				committed = errors.Is(err, errDurability)
				return err
			}
			committed = true
			return deleteKnown(h.ram, monitorFile)
		}
	}
	e = n.switchTo(candidate, c)
	if e == nil {
		e = confirm()
		if e == nil {
			e = h.verifyBindings(candidate)
		}
	}
	if e != nil && committed {
		return h.publish(candidate, links, receipt, e)
	}
	if paused && mode == "enable" {
		if e == nil {
			e = removeDurable(marker)
			if errors.Is(e, errDurability) {
				return h.publish(old, links, receipt, e)
			}
		}
		if e != nil {
			if undo := h.removePolicy(); undo != nil {
				e = errors.New("restore_failed")
			}
			return h.publish(old, links, "", e)
		}
	}
	if e != nil && !changed {
		return h.publish(old, links, receipt, e)
	}
	if e != nil {
		if err := h.probes(old, links, false); err != nil {
			pendingLinks(old, links)
		}
		before, inspectErr := h.inspect(old, links)
		n.commit = nil
		n.prior = nil
		if inspectErr != nil {
			e = errors.New("restore_failed")
		} else if undo := n.switchTo(old, before); undo != nil && !errors.Is(undo, errSetFull) {
			e = errors.New("restore_failed")
		}
		return h.publish(old, links, receipt, e)
	}
	return h.publish(candidate, links, receipt, probeErr)
}

func (h Host) network() Network {
	return Network{run: h.run, journal: filepath.Join(h.ram, "owners"), dns: h.dns, backup: func() (Policy, error) { return h.stored("previous.json") }}
}
func (h Host) removePolicy() error {
	return h.network().switchTo(Policy{}, Context{})
}
