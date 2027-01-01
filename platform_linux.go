//go:build linux && arm64

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func uptime() (int64, error) {
	var sys syscall.Sysinfo_t
	err := syscall.Sysinfo(&sys)
	return sys.Uptime, err
}

func privateDir(path string) error {
	if e := os.Mkdir(path, 0700); e != nil && !os.IsExist(e) {
		return e
	}
	i, e := os.Lstat(path)
	if e != nil || !i.IsDir() || i.Mode().Perm()&0077 != 0 || i.Sys().(*syscall.Stat_t).Uid != 0 {
		return errors.New("unsafe_directory")
	}
	return nil
}
func routerCommand(args []string) (result error) {
	if os.Geteuid() != 0 || len(args) == 0 {
		return errors.New("lab_command")
	}
	if len(args) == 1 && args[0] == "monitor-run-lab" {
		return monitorRun()
	}
	var monitorSession string
	if len(args) == 2 && args[0] == "sync-monitor-lab" {
		if !tokenPattern.MatchString(args[1]) {
			return errors.New("probe_state")
		}
		monitorSession = args[1]
		args = []string{"sync"}
	}
	var q webCall
	os.Clearenv()
	if e := os.Setenv("PATH", "/bin:/sbin:/usr/bin:/usr/sbin"); e != nil {
		return e
	}
	h := router()
	if len(args) == 1 && args[0] == "checked-dns-lab" {
		return h.serveGate()
	}
	if len(args) == 2 && args[0] == "postconf" {
		if !h.owned() {
			return errors.New("owner")
		}
		if e := privateDir(h.ram); e != nil {
			return e
		}
		return h.postconf(args[1])
	}
	if len(args) != 1 && !(len(args) == 3 && args[0] == "route-lab") {
		return errors.New("arguments")
	}
	mode := args[0]
	var input []byte
	if mode == "console-lab" {
		frame, err := readRequest(os.Stdin, maxConfig+129, 5*time.Second)
		if err != nil {
			return err
		}
		q, input, err = parseFrame(frame)
		if err != nil {
			return err
		}
	} else if mode == "monitor-lab" {
		var err error
		input, err = readRequest(os.Stdin, 128, 5*time.Second)
		if err != nil {
			return err
		}
	} else if mode == "import-lab" {
		var err error
		input, err = io.ReadAll(io.LimitReader(os.Stdin, maxConfig+1))
		if err != nil {
			return err
		}
	}
	cleanup := mode == "disable" || mode == "uninstall-lab" || mode == "web-readonly"
	// Verify the model and role before creating anything in /tmp.
	if e := h.checkHost(true); e != nil {
		return e
	}
	locked := false
	if mode == "sync" && monitorSession == "" {
		// Never overwrite a more recent receipt without the lock. A
		// best-effort diagnostic has no addresses, arguments or keys.
		defer func() {
			if result != nil && !locked {
				_, _ = h.run("logger -t xt12e sync_lock_failed", "")
			}
		}()
	}
	if mode == "uninstall-lab" {
		if _, e := os.Lstat(h.home); os.IsNotExist(e) {
			return nil
		}
	}
	flags := os.O_CREATE | os.O_RDWR
	if monitorSession != "" {
		// A revoked runner must not recreate RAM state after uninstall.
		i, err := os.Lstat(h.ram)
		if os.IsNotExist(err) {
			return errMonitorRevoked
		}
		if err != nil || !i.IsDir() || i.Mode().Perm()&0077 != 0 || i.Sys().(*syscall.Stat_t).Uid != 0 {
			return errors.New("unsafe_directory")
		}
		flags = os.O_RDWR
	} else if e := privateDir(h.ram); e != nil {
		return e
	}
	lock, e := os.OpenFile(filepath.Join(h.ram, "lock"), flags, 0600)
	if e != nil {
		if monitorSession != "" && os.IsNotExist(e) {
			return errMonitorRevoked
		}
		return e
	}
	defer lock.Close()
	// At most one sync waits behind the active command, including a read-only
	// check. Release the queue lock before sampling the network, so an event
	// arriving during reconciliation can schedule the next sample.
	if mode == "sync" && monitorSession == "" {
		queue, err := os.OpenFile(filepath.Join(h.ram, "pending"), os.O_CREATE|os.O_RDWR, 0600)
		if err != nil {
			return err
		}
		defer queue.Close()
		err = syscall.Flock(int(queue.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil
		}
		if err != nil {
			return err
		}
		if err = waitLock(lock, 30*time.Second); err != nil {
			return err
		}
		if err = syscall.Flock(int(queue.Fd()), syscall.LOCK_UN); err != nil {
			return err
		}
	} else {
		timeout := 10 * time.Second
		if monitorSession != "" {
			// The runner is already a singleton and need not create a queue
			// file which could race with removal of the RAM directory.
			timeout = 30 * time.Second
		}
		if err := waitLock(lock, timeout); err != nil {
			if monitorSession != "" {
				if _, check := h.monitorRecord(monitorSession); errors.Is(check, errMonitorRevoked) {
					return check
				}
			}
			return err
		}
	}
	locked = true
	if monitorSession != "" {
		// Check revocation before publishing or doing any reconciliation.
		if !h.owned() {
			return errMonitorRevoked
		}
		if err := h.requireMonitor(monitorSession); err != nil {
			return err
		}
	}
	if !cleanup {
		if e := h.compatible(); e != nil {
			if h.owned() {
				p, _ := h.stored("rules.json")
				return h.publish(p, Links{}, "", e)
			}
			return e
		}
	}
	if mode == "install-lab" {
		var stat syscall.Statfs_t
		exe, e := os.Executable()
		if e != nil {
			return e
		}
		binary, e := readLimit(exe, 12<<20)
		if e != nil {
			return e
		}
		if syscall.Statfs("/jffs", &stat) != nil || stat.Bavail*uint64(stat.Bsize) < uint64(2*len(binary)+(2<<20)) {
			return errors.New("jffs_space")
		}
		for _, path := range []string{filepath.Dir(h.home), h.hooks} {
			if e = os.Mkdir(path, 0755); e != nil && !os.IsExist(e) {
				return e
			}
			d, err := os.Lstat(path)
			if err != nil || !d.IsDir() || d.Mode().Perm()&0022 != 0 {
				return errors.New("unsafe_jffs")
			}
		}
		return h.deploy(binary)
	}
	if !h.owned() {
		return errors.New("not_installed")
	}
	if cleanup && mode != "web-readonly" {
		if err := h.cleanupPreflight(); err != nil {
			p, _ := h.stored("rules.json")
			return h.publish(p, Links{}, "", err)
		}
	}
	switch mode {
	case "console-lab":
		body, e := h.consoleReply(q, input)
		if e != nil {
			return e
		}
		_, e = os.Stdout.Write(body)
		return e
	case "route-lab":
		if len(args) != 3 {
			return errors.New("arguments")
		}
		report, err := h.lookup(args[1], args[2])
		if err == nil {
			fmt.Println(report)
		}
		return err
	case "web-write-lab", "web-readonly":
		return h.setAccess(mode == "web-write-lab")
	case "monitor-lab":
		return h.setMonitor(input)
	case "import-lab":
		return h.applyInput(mode, input)
	case "boot":
		if err := deleteKnown(h.ram, monitorFile); err != nil {
			return err
		}
		if err := h.webMode(false); err != nil {
			return err
		}
		return h.boot()
	case "uninstall-lab":
		if e := h.uninstall(); e != nil {
			return e
		}
		if e := os.Remove(lock.Name()); e != nil {
			return e
		}
		return os.Remove(h.ram)
	case "check", "sync", "rollback", "disable", "enable":
		return h.apply(mode)
	default:
		return errors.New("unknown_command")
	}
}

// Explicit local opt-in only. A Linux abstract socket provides one process
// per network namespace without a persistent PID/lock file or PID reuse.
func monitorRun() error {
	h := router()
	m, err := h.monitorRecord("")
	if err != nil {
		return err
	}
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return errors.New("monitor_socket")
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrUnix{Name: "@xt12e-monitor-lab"}); err != nil {
		return errors.New("monitor_running")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return monitorLoop(ctx, m.Session, func(session string) error {
		return routerCommand([]string{"sync-monitor-lab", session})
	}, h.monitorPause, waitMonitor)
}

// Bind before connect. Never retry through the default interface, never
// resolve host names, and never send application data or credentials.
func boundTCP(dev string, dst netip.AddrPort) (bool, error) {
	if !tunnel.MatchString(dev) || !dst.Addr().Is4() {
		return false, errors.New("probe_address")
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, syscall.IPPROTO_TCP)
	if err != nil {
		return false, errors.New("probe_socket")
	}
	defer syscall.Close(fd)
	timeout := syscall.Timeval{Usec: 750000}
	if syscall.SetsockoptString(fd, syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, dev) != nil ||
		syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_SNDTIMEO, &timeout) != nil {
		return false, errors.New("probe_binding")
	}
	err = syscall.Connect(fd, &syscall.SockaddrInet4{Addr: dst.Addr().As4(), Port: int(dst.Port())})
	switch err {
	case nil:
		return true, nil
	case syscall.EINPROGRESS, syscall.ETIMEDOUT, syscall.ECONNREFUSED, syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.ECONNRESET:
		return false, nil
	}
	return false, errors.New("probe_connect")
}

func waitLock(file *os.File, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			if err != nil {
				return err
			}
			actual, e := file.Stat()
			path, other := os.Lstat(file.Name())
			if e != nil || other != nil || !os.SameFile(actual, path) {
				return errors.New("lock_changed")
			}
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("busy")
		}
		time.Sleep(100 * time.Millisecond)
	}
}
