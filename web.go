package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

type webCall struct {
	action, token, match, request string
	length                        int
}

func parseCall(action, token, match, request, size string) (webCall, error) {
	n, err := strconv.Atoi(size)
	q := webCall{action, token, match, request, n}
	if err != nil || n < 2 || n > maxConfig || strconv.Itoa(n) != size ||
		!tokenPattern.MatchString(q.request) || !tokenPattern.MatchString(q.token) ||
		len(q.match) != 34 || q.match[0] != '"' || q.match[33] != '"' || !tokenPattern.MatchString(q.match[1:33]) ||
		(q.action != "save" && q.action != "rollback" && q.action != "route") {
		return webCall{}, errors.New("request")
	}
	return q, nil
}

// A single bounded stdin frame for an already authenticated administrator
// command. No CGI environment, filenames, shell arguments or arbitrary verbs.
func (q webCall) frame(body []byte) []byte {
	if q.action == "status" {
		return []byte("XT12E1 status\n")
	}
	line := fmt.Sprintf("XT12E1 %s %s %s %s %d\n", q.action, q.token, q.match, q.request, q.length)
	return append([]byte(line), body...)
}

func parseFrame(frame []byte) (webCall, []byte, error) {
	line, body, found := bytes.Cut(frame, []byte{'\n'})
	if found && string(line) == "XT12E1 status" && len(body) == 0 {
		return webCall{action: "status"}, nil, nil
	}
	fields := strings.Split(string(line), " ")
	if !found || len(line) > 128 || len(fields) != 6 || fields[0] != "XT12E1" {
		return webCall{}, nil, errors.New("frame")
	}
	q, e := parseCall(fields[1], fields[2], fields[3], fields[4], fields[5])
	if e != nil || len(body) != q.length {
		return webCall{}, nil, errors.New("frame")
	}
	return q, body, nil
}

func (h Host) consoleReply(q webCall, input []byte) ([]byte, error) {
	if q.action != "status" {
		return h.webReply(q, input)
	}
	// Read only the published snapshot. A GET never rotates another
	// tab's nonce or triggers a service action.
	s := h.status()
	if s.Owner != "xt12e-v1" || s.Version != version {
		return nil, errors.New("status")
	}
	if s.Verified {
		p, err := h.stored("rules.json")
		if err != nil || revision(p) != s.Revision {
			return nil, errors.New("stale")
		}
	}
	s.Write = s.Write && h.webWriter()
	return json.Marshal(s)
}

// Read the whole bounded frame before acquiring the router lock.
func readRequest(r io.Reader, limit int, deadline time.Duration) ([]byte, error) {
	done := make(chan []byte, 1)
	go func() {
		b, e := io.ReadAll(io.LimitReader(r, int64(limit)+1))
		if e != nil {
			b = nil
		}
		done <- b
	}()
	select {
	case b := <-done:
		if len(b) > 0 && len(b) <= limit {
			return b, nil
		}
		return nil, errors.New("length")
	case <-time.After(deadline):
		return nil, errors.New("timeout")
	}
}

// Called under the same lock as CLI imports, hooks, and reconciliation.
// Responses for authorized operations include a receipt on both success
// and application failure. A rejected request must never reuse an old one.
func (h Host) webReply(q webCall, input []byte) ([]byte, error) {
	before := h.status().Token
	err := h.submit(q, input)
	s := h.status()
	if s.Owner != "xt12e-v1" || before == s.Token || s.Receipt != q.request || s.Verified != (err == nil) || (s.Error == "") != s.Verified {
		if err != nil {
			return nil, err
		}
		return nil, errors.New("receipt")
	}
	return json.Marshal(s)
}

func (h Host) submit(q webCall, input []byte) error {
	if !h.statusSafe() {
		return errors.New("status_conflict")
	}
	if !h.webWriter() {
		return errors.New("read_only")
	}
	s := h.status()
	age := time.Now().Unix() - s.Time
	if !s.Write || !s.Verified || s.Version != version || age < 0 || age > 120 ||
		len(input) != q.length || len(input) > maxConfig || !tokenPattern.MatchString(q.request) ||
		!tokenPattern.MatchString(s.Token) || subtle.ConstantTimeCompare([]byte(q.token), []byte(s.Token)) != 1 ||
		q.match != strconv.Quote(s.Revision) {
		return errors.New("stale")
	}
	switch q.action {
	case "rollback":
		if !s.Previous || string(input) != "{}" {
			return errors.New("rollback_request")
		}
	case "route":
		d := json.NewDecoder(bytes.NewReader(input))
		if err := shape(d, "route"); err != nil {
			return err
		}
		var a struct{ Source, Target string }
		if json.Unmarshal(input, &a) != nil || a.Source == "" || a.Target == "" {
			return errors.New("route_request")
		}
		p, err := h.stored("rules.json")
		if err != nil || revision(p) != s.Revision {
			return errors.New("stale")
		}
		result, err := h.lookup(a.Source, a.Target)
		links := h.links()
		if e := h.probes(p, links, false); err == nil {
			err = e
		}
		return h.publish(p, links, q.request, err, result)
	case "save":
	default:
		return errors.New("action")
	}
	return h.transition(q.action, input, q.request, s.Revision)
}
