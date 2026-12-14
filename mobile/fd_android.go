// SPDX-License-Identifier: Apache-2.0
//go:build android

package mobile

import (
	"os"

	"github.com/krolbot/tunnly-tun/internal/engine"
	"golang.org/x/sys/unix"
)

// SocketOwner resolves Android socket owners only during explicit app capture.
type SocketOwner interface {
	Lookup(network string, local []byte, localPort int, remote []byte, remotePort int) int
}

func (d *Diagnostics) ConfigureAppCapture(maxFlows int, owner SocketOwner) error {
	if owner == nil || maxFlows <= 0 {
		return engine.ErrConfig
	}
	return d.configureCapture(maxFlows, 0, 0, owner.Lookup)
}

func StartFD(p *Profile, fd, mtu int, link Link) (*Session, error) {
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if err != nil || flags&unix.O_NONBLOCK == 0 {
		return nil, engine.ErrConfig
	}
	owned, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, engine.ErrStart
	}
	return start(p, mtu, link, func() (engine.Port, error) {
		fd, err := unix.FcntlInt(uintptr(owned), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			return nil, engine.ErrStart
		}
		// NewFile registers an already nonblocking FD with the Go poller; Close wakes Read.
		return fdPort{os.NewFile(uintptr(fd), "tunnly-tun")}, nil
	}, func() { _ = unix.Close(owned) }, func() bool { return true })
}

type fdPort struct{ f *os.File }

func (p fdPort) ReadPacket(b []byte) (int, error) { return p.f.Read(b) }
func (p fdPort) WritePacket(b []byte) error       { _, e := p.f.Write(b); return e }
func (p fdPort) Close() error                     { return p.f.Close() }
