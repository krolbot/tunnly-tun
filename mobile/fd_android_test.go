// SPDX-License-Identifier: Apache-2.0
package mobile

import (
	"errors"
	"testing"

	"github.com/krolbot/tunnly-tun/internal/engine"
	"golang.org/x/sys/unix"
)

func TestStartFDLeavesDescriptorAndFlagsWithHost(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	host, peer := fds[0], fds[1]
	t.Cleanup(func() { _ = unix.Close(host); _ = unix.Close(peer) })
	profile, err := Prepare("xray", `{"dns":{"servers":["192.0.2.53"]},"inbounds":[{"protocol":"tun","tag":"test","settings":{"gateway":["198.18.0.1"]}}],"outbounds":[{"protocol":"blackhole"}]}`, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := StartFD(profile, host, 1400, fdTestLink{}); !errors.Is(err, engine.ErrConfig) {
		t.Fatalf("blocking descriptor: %v", err)
	}
	if err := unix.SetNonblock(host, true); err != nil {
		t.Fatal(err)
	}
	before, err := unix.FcntlInt(uintptr(host), unix.F_GETFL, 0)
	if err != nil {
		t.Fatal(err)
	}
	s, err := StartFD(profile, host, 1400, fdTestLink{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Stop(2000) })
	waitState(t, s, "running")
	if err := s.Stop(2000); err != nil {
		t.Fatal(err)
	}
	after, err := unix.FcntlInt(uintptr(host), unix.F_GETFL, 0)
	if err != nil || after != before {
		t.Fatalf("host descriptor flags: before=%#x after=%#x err=%v", before, after, err)
	}
	if _, err := unix.Write(peer, []byte{42}); err != nil {
		t.Fatal(err)
	}
	var buf [1]byte
	if n, err := unix.Read(host, buf[:]); err != nil || n != 1 || buf[0] != 42 {
		t.Fatalf("host descriptor read: n=%d data=%v err=%v", n, buf, err)
	}
}

type fdTestLink struct{}

func (fdTestLink) Protect(int) bool      { return true }
func (fdTestLink) Resolve(string) string { return "" }
