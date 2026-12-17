// SPDX-License-Identifier: Apache-2.0
//go:build darwin && !ios

package desktop

import (
	"fmt"

	"golang.org/x/sys/unix"
)

func (l *Link) bind(fd int) error {
	socket, err := unix.Getsockname(fd)
	if err != nil {
		return err
	}
	switch socket.(type) {
	case *unix.SockaddrInet4:
		return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF, l.index)
	case *unix.SockaddrInet6:
		return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, l.index)
	default:
		return fmt.Errorf("unsupported socket family %T", socket)
	}
}
