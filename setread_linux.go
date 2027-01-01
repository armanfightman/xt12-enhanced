//go:build linux && arm64

package main

import (
	"net/netip"
	"sync/atomic"
	"syscall"
	"time"
)

var setReadSeq atomic.Uint32

func openSetReader() (int, uint32) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_NETFILTER)
	if err != nil {
		return -1, 0
	}
	if syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}) == nil &&
		syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Usec: 75000}) == nil {
		own, err := syscall.Getsockname(fd)
		if local, ok := own.(*syscall.SockaddrNetlink); err == nil && ok && local.Family == syscall.AF_NETLINK && local.Pid != 0 && local.Groups == 0 {
			return fd, local.Pid
		}
	}
	syscall.Close(fd)
	return -1, 0
}

// Only the kernel may reply. Do not retain a socket or any membership
// between lookups. Each dump is bounded in time, bytes and datagrams.
func (d *setDump) read(fd int, buf []byte, deadline time.Time, visit setVisitor) bool {
	d.seq = setReadSeq.Add(1)
	request := d.request()
	if len(request) == 0 || !time.Now().Before(deadline) ||
		syscall.Sendto(fd, request, syscall.MSG_DONTWAIT, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}) != nil {
		return false
	}
	// At most 8192 IPv4 entries of 24 bytes each plus multipart framing.
	left := 256 << 10
	for range 64 {
		n, control, flags, from, err := syscall.Recvmsg(fd, buf, nil, 0)
		peer, ok := from.(*syscall.SockaddrNetlink)
		if err != nil || n <= 0 || n > left || n > len(buf) || control != 0 || flags != 0 ||
			!ok || peer.Family != syscall.AF_NETLINK || peer.Pid != 0 || peer.Groups != 0 ||
			!time.Now().Before(deadline) || !d.receive(buf[:n], visit) {
			return false
		}
		left -= n
		if d.done {
			return time.Now().Before(deadline)
		}
	}
	return false
}

func gateMembers(set string, needed map[netip.Addr]bool, minTTL int) bool {
	d := newTimedMembers(set, needed, minTTL)
	if d == nil {
		return false
	}
	deadline := time.Now().Add(150 * time.Millisecond)
	fd, port := openSetReader()
	if fd < 0 {
		return false
	}
	defer syscall.Close(fd)
	d.port = port
	var buf [32 << 10]byte
	return d.read(fd, buf[:], deadline, d.member)
}
