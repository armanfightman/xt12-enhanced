//go:build linux && arm64

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// Readiness is an exclusive lock on a private inode, acquired only after
// BOTH listeners are bound. Unlinking it under the policy lock revokes
// this generation. Never kill a process based on a stale PID.
func (h Host) gateReady() bool {
	f, e := os.Open(filepath.Join(h.ram, gateFile))
	if e != nil {
		return false
	}
	defer f.Close()
	return syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB) == syscall.EWOULDBLOCK
}

func (h Host) ensureGate(enable bool) error {
	path := filepath.Join(h.ram, gateFile)
	if !enable {
		lease, e := os.Open(path)
		if os.IsNotExist(e) {
			return nil
		}
		if e != nil {
			return errGate
		}
		defer lease.Close()
		if e = deleteKnown(h.ram, gateFile); e != nil {
			return e
		}
		// The old instance closes its sockets before releasing the file.
		for range 60 {
			if syscall.Flock(int(lease.Fd()), syscall.LOCK_SH|syscall.LOCK_NB) == nil {
				return nil
			}
			time.Sleep(20 * time.Millisecond)
		}
		return errGate
	}
	if h.gateReady() {
		return nil
	}
	if e := deleteKnown(h.ram, gateFile, gateDiagnostic); e != nil {
		return e
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		return errGate
	}
	cmd := exec.Command(program, "checked-dns-lab")
	cmd.ExtraFiles = []*os.File{f}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	e = cmd.Start()
	f.Close()
	if e == nil {
		defer cmd.Process.Release()
		for range 100 {
			time.Sleep(20 * time.Millisecond)
			if h.gateReady() {
				return nil
			}
		}
	}
	_ = deleteKnown(h.ram, gateFile)
	return errGate
}

func (h Host) leaseCurrent(lease *os.File) bool {
	st, e := lease.Stat()
	live, other := os.Lstat(filepath.Join(h.ram, gateFile))
	return e == nil && other == nil && live.Mode().IsRegular() && live.Mode().Perm() == 0600 && os.SameFile(st, live)
}

func localDNS(port int) *syscall.SockaddrInet4 {
	return &syscall.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}
}

func gateListener(kind int) (int, error) {
	fd, e := syscall.Socket(syscall.AF_INET, kind|syscall.SOCK_CLOEXEC, 0)
	if e != nil {
		return -1, errGate
	}
	if kind == syscall.SOCK_STREAM {
		e = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	}
	if e == nil {
		e = syscall.Bind(fd, localDNS(955))
	}
	if e == nil && kind == syscall.SOCK_STREAM {
		e = syscall.Listen(fd, 16)
	}
	if e != nil {
		syscall.Close(fd)
		return -1, errGate
	}
	return fd, nil
}

func gateFrame(b []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)
}

func gateRead(f *os.File, max int) []byte {
	var header [2]byte
	if _, e := io.ReadFull(f, header[:]); e != nil {
		return nil
	}
	size := int(binary.BigEndian.Uint16(header[:]))
	if size < 12 || size > max {
		return nil
	}
	b := make([]byte, size)
	if _, e := io.ReadFull(f, b); e != nil {
		return nil
	}
	return b
}

// Read the actual daemon, not a process list or a cached PID. Require
// the approved executable and an unchanged pidfile across both reads.
func (h Host) gateDaemon() bool {
	pid := h.dnsPIDNumber()
	if pid == "" {
		return false
	}
	dir := "/proc/" + pid
	name, err := readLimit(dir+"/comm", 32)
	if err != nil || string(name) != "dnsmasq\n" {
		return false
	}
	want, err := os.Stat("/usr/sbin/dnsmasq")
	if err != nil || !want.Mode().IsRegular() {
		return false
	}
	got, err := os.Stat(dir + "/exe")
	return err == nil && os.SameFile(want, got) && pid == h.dnsPIDNumber()
}

// One fixed-size, best-effort record per worker. Only constant stages,
// never addresses, request data, raw errors or process output.
func gateFailure(file *os.File, stage string) {
	if file != nil {
		_, _ = file.WriteAt([]byte(fmt.Sprintf("%-16s\n", stage)), 0)
	}
}

// Always use a new TCP connection to the nominated local resolver. It
// removes UDP truncation from the upstream path. No other destination is
// accepted and there is no fallback to the host's default resolver.
func gateLookup(q []byte) []byte {
	fd, e := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if e != nil {
		return nil
	}
	timeout := syscall.Timeval{Usec: 500000}
	if syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_SNDTIMEO, &timeout) != nil || syscall.Connect(fd, localDNS(11554)) != nil || syscall.SetNonblock(fd, true) != nil {
		syscall.Close(fd)
		return nil
	}
	f := os.NewFile(uintptr(fd), "upstream")
	defer f.Close()
	if f.SetDeadline(time.Now().Add(time.Second)) != nil {
		return nil
	}
	if _, e = f.Write(gateFrame(q)); e != nil {
		return nil
	}
	return gateRead(f, proofMaxPacket)
}

const gateLimit = 16

type gateRequest struct {
	name     string
	policy   []byte
	out      []byte
	records  []proofRecord
	opt      bool
	received time.Time
	send     func([]byte) error
	done     chan error
}

func gateError(q []byte, code byte) []byte {
	if len(q) < 12 {
		return nil
	}
	out := bytes.Clone(q[:12])
	out[2], out[3] = 0x81, 0x80|code
	clear(out[4:])
	if plain, _, _, _ := proofINQuestion(q); plain != nil {
		out[5] = 1
		out = append(out, plain[12:]...)
	}
	return out
}

func (h Host) gateQuery(diag *os.File, b []byte, send func([]byte) error, ready chan<- *gateRequest) {
	q, name, kind, opt := proofINQuestion(b)
	if q == nil {
		if len(b) >= 12 {
			send(gateRefuse(b))
		}
		return
	}
	// Local IPv4 profile. No IPv6, SVCB or HTTPS hints. Other types
	// cannot be used to obtain alternative unchecked addresses either.
	if kind != 1 {
		code := byte(2)
		if kind == 28 || kind == 64 || kind == 65 {
			code = 0
		}
		out := gateError(q, code)
		if opt {
			out = proofOffer(out)
		}
		send(out)
		return
	}
	file := filepath.Join(h.home, "rules.json")
	policy, e := readLimit(file, maxConfig)
	if e == nil {
		a := gateLookup(q)
		received := time.Now()
		out, records, ok := gateAnswer(q, a)
		if ok && len(records) == 0 {
			if opt {
				out = proofOffer(out)
			}
			send(out)
			return
		}
		if !ok {
			if a == nil {
				gateFailure(diag, "transport")
			} else {
				gateFailure(diag, "response")
			}
		} else {
			r := &gateRequest{name, policy, out, records, opt, received, send, make(chan error, 1)}
			ready <- r
			if e := <-r.done; e != errGate {
				return
			}
		}
	} else {
		gateFailure(diag, "policy")
	}
	out := gateError(q, 2)
	if opt {
		out = proofOffer(out)
	}
	send(out)
}

// Cache only pure compilation. The exact input bytes are re-read at
// lookup and again under lock. Never cache owners, membership or rules.
type gateCompiler struct {
	data []byte
	p    Policy
	want Owners
}

func (g *gateCompiler) compile(data []byte) (Policy, error) {
	if len(data) > 0 && bytes.Equal(g.data, data) {
		return g.p, nil
	}
	p, e := parse(data)
	if e != nil || !p.Config.CheckedDNS {
		return Policy{}, errGate
	}
	g.data, g.p, g.want = data, p, p.owners()
	return p, nil
}

// Upstream I/O is outside the lock. Commit the burst against one policy
// and hold the lock through every successful write to the local resolver.
func (h Host) admitDNS(lease, diag *os.File, group []*gateRequest, compiler *gateCompiler) bool {
	f, e := os.OpenFile(filepath.Join(h.ram, "lock"), os.O_RDWR, 0)
	if e != nil {
		gateFailure(diag, "admission")
		return false
	}
	defer f.Close()
	if !h.leaseCurrent(lease) || waitLock(f, 500*time.Millisecond) != nil || !h.leaseCurrent(lease) || !h.owned() {
		gateFailure(diag, "admission")
		return false
	}
	if _, e = os.Lstat(filepath.Join(h.home, "disabled")); !os.IsNotExist(e) {
		gateFailure(diag, "admission")
		return false
	}
	data, e := readLimit(filepath.Join(h.home, "rules.json"), maxConfig)
	if e != nil {
		gateFailure(diag, "admission")
		return false
	}
	p, e := compiler.compile(data)
	if e != nil || !p.Config.CheckedDNS {
		gateFailure(diag, "admission")
		return false
	}
	n := h.network()
	a, e := loadOwners(n.journal)
	if e != nil || !a.Firewall || !a.describes(compiler.want) {
		gateFailure(diag, "admission")
		return false
	}
	raw, e := n.rawBindings(p, a.Parked)
	if e != nil || raw == "" {
		gateFailure(diag, "admission")
		return false
	}
	idx := gateIndex(raw)
	plan := gatePlan{}
	for _, r := range group {
		if time.Since(r.received) > 2*time.Second || !bytes.Equal(r.policy, data) || !plan.add(idx, r.name, r.records) {
			gateFailure(diag, "admission")
			return false
		}
	}
	ctx, cancel := context.WithDeadline(context.Background(), group[0].received.Add(2500*time.Millisecond))
	defer cancel()
	h.run = func(line, input string) (string, error) {
		if ctx.Err() != nil {
			return "", errGate
		}
		return runSystem(ctx, line, input, f)
	}
	n.run = h.run
	d := gateForward(raw)
	if h.verifyDNSConfig(d) != nil {
		gateFailure(diag, "front")
		return false
	}
	if err := plan.apply(ctx, n, a, p); err != nil {
		switch {
		case errors.Is(err, errSetFull):
			gateFailure(diag, "capacity")
		case errors.Is(err, errRecall):
			gateFailure(diag, "recovery")
		default:
			gateFailure(diag, "kernel")
		}
		return false
	}
	if h.verifyDNSConfig(d) != nil || !h.gateDaemon() || ctx.Err() != nil || !h.leaseCurrent(lease) {
		gateFailure(diag, "generation")
		return false
	}
	for _, r := range group {
		if !ageGateAnswer(r.out, r.records, time.Since(r.received)) {
			gateFailure(diag, "expiry")
			r.done <- errGate
			continue
		}
		out := r.out
		if r.opt {
			out = proofOffer(out)
		}
		// A shared classification may predate this client. Never delete
		// a membership on send failure or append a second frame to TCP.
		r.done <- r.send(out)
	}
	return true
}

func (h Host) serveGate() error {
	lease := os.NewFile(3, gateFile)
	syscall.CloseOnExec(3)
	if !h.leaseCurrent(lease) || !h.owned() || h.compatible() != nil {
		return errGate
	}
	defer lease.Close()
	diag, _ := os.OpenFile(filepath.Join(h.ram, gateDiagnostic), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if diag != nil {
		defer diag.Close()
	}
	udp, e := gateListener(syscall.SOCK_DGRAM)
	if e != nil {
		return e
	}
	defer syscall.Close(udp)
	tcp, e := gateListener(syscall.SOCK_STREAM)
	if e != nil {
		return e
	}
	defer syscall.Close(tcp)
	if _, e = fmt.Fprintln(lease, os.Getpid()); e != nil || waitGate(lease) != nil {
		return errGate
	}
	jobs := make(chan struct{}, gateLimit)
	ready := make(chan *gateRequest, gateLimit)
	stopped := make(chan struct{}, 2)
	go func() {
		defer func() { stopped <- struct{}{} }()
		for {
			b := make([]byte, 513)
			n, from, err := syscall.Recvfrom(udp, b, 0)
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			if err != nil {
				return
			}
			if n > 512 {
				continue
			}
			select {
			case jobs <- struct{}{}:
				go func() {
					defer func() { <-jobs }()
					h.gateQuery(diag, b[:n], func(reply []byte) error { return syscall.Sendto(udp, reply, syscall.MSG_DONTWAIT, from) }, ready)
				}()
			default:
				if n >= 12 {
					_ = syscall.Sendto(udp, gateError(b[:n], 2), syscall.MSG_DONTWAIT, from)
				}
			}
		}
	}()
	go func() {
		defer func() { stopped <- struct{}{} }()
		for {
			fd, _, err := syscall.Accept4(tcp, syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK)
			if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.ECONNABORTED) {
				continue
			}
			if err != nil {
				return
			}
			select {
			case jobs <- struct{}{}:
				go func() {
					defer func() { <-jobs }()
					f := os.NewFile(uintptr(fd), "resolver")
					defer f.Close()
					if f.SetDeadline(time.Now().Add(4*time.Second)) != nil {
						return
					}
					if b := gateRead(f, 512); b != nil {
						h.gateQuery(diag, b, func(reply []byte) error {
							if err := f.SetWriteDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
								return err
							}
							_, err := f.Write(gateFrame(reply))
							return err
						}, ready)
					}
				}()
			default:
				syscall.Close(fd)
			}
		}
	}()
	var compiler gateCompiler
	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-stopped:
			return errGate
		case <-tick.C:
			if !h.leaseCurrent(lease) {
				return nil
			}
		case first := <-ready:
			if !h.leaseCurrent(lease) {
				return nil
			}
			group := []*gateRequest{first}
			end := time.NewTimer(3 * time.Millisecond)
		collect:
			for len(group) < gateLimit {
				select {
				case r := <-ready:
					group = append(group, r)
				case <-end.C:
					break collect
				}
			}
			end.Stop()
			if !h.admitDNS(lease, diag, group, &compiler) {
				for _, r := range group {
					r.done <- errGate
				}
			}
		}
	}
}

func waitGate(f *os.File) error {
	for range 10 {
		if e := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e == nil {
			return nil
		}
		time.Sleep(5 * time.Millisecond)
	}
	return errGate
}
