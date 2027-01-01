//go:build !linux || !arm64

package main

import "net/netip"

// Host tests use the CLI fixture and never open a netlink socket.
func gateMembers(string, map[netip.Addr]bool, int) bool { return false }
