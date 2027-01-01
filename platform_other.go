//go:build !linux || !arm64

package main

import (
	"errors"
	"net/netip"
	"time"
)

// Host-side tests only. ARM64 uses the system boot clock.
func uptime() (int64, error) { return time.Now().Unix(), nil }

func boundTCP(string, netip.AddrPort) (bool, error) { return false, errors.New("lab_only") }

func routerCommand(args []string) error {
	if len(args) == 4 && args[0] == "console" {
		return desktopConsole(args[1], args[2], args[3])
	}
	return errors.New("router commands require an isolated XT12 lab")
}

// No router service is launched by host builds.
func (h Host) gateReady() bool { return false }
func (h Host) ensureGate(enable bool) error {
	if enable {
		return errGate
	}
	return nil
}
