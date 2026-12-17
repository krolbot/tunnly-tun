// SPDX-License-Identifier: Apache-2.0
//go:build linux && !android

package desktop

import (
	"net"
	"net/netip"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestProtectBindsSocketAndFailsClosed(t *testing.T) {
	loopback, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skipf("loopback interface: %v", err)
	}
	link, err := NewLink(loopback.Index, []netip.Addr{netip.MustParseAddr("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	if link.Protect(-1) {
		t.Fatal("invalid descriptor was accepted")
	}

	var bound string
	listener := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		return raw.Control(func(fd uintptr) {
			if !link.Protect(int(fd)) {
				t.Errorf("Protect rejected socket")
				return
			}
			var err error
			bound, err = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
			if err != nil {
				t.Errorf("read SO_BINDTODEVICE: %v", err)
			}
		})
	}}
	packet, err := listener.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	if bound != loopback.Name {
		t.Fatalf("bound interface = %q, want %q", bound, loopback.Name)
	}
}

func TestNewLinkRejectsMissingPhysicalPath(t *testing.T) {
	if _, err := NewLink(0, []netip.Addr{netip.MustParseAddr("127.0.0.1")}); err == nil {
		t.Fatal("accepted missing interface")
	}
	loopback, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skipf("loopback interface: %v", err)
	}
	if _, err := NewLink(loopback.Index, nil); err == nil {
		t.Fatal("accepted missing DNS")
	}
}
