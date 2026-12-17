// SPDX-License-Identifier: Apache-2.0
//go:build windows

package desktop

import (
	"fmt"
	"math/bits"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	soProtocolInfoW = 0x2005
	ipUnicastIF     = 31
	ipv6UnicastIF   = 31
)

func (l *Link) bindIPv4(fd int) error {
	return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIF, int(bits.ReverseBytes32(uint32(l.index))))
}

func (l *Link) bind(fd int) error {
	var info windows.WSAProtocolInfo
	size := int32(unsafe.Sizeof(info))
	if err := windows.Getsockopt(windows.Handle(fd), windows.SOL_SOCKET, soProtocolInfoW, (*byte)(unsafe.Pointer(&info)), &size); err != nil {
		return err
	}
	switch info.AddressFamily {
	case windows.AF_INET:
		return l.bindIPv4(fd)
	case windows.AF_INET6:
		if err := windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, ipv6UnicastIF, l.index); err != nil {
			return err
		}
		v6only, err := windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, windows.IPV6_V6ONLY)
		if err != nil {
			return err
		}
		// AWG opens separate udp4 and udp6 sockets. An IPv6-only socket
		// is fully protected above; only dual-stack sockets also carry IPv4.
		if v6only != 0 {
			return nil
		}
		return l.bindIPv4(fd)
	default:
		return fmt.Errorf("unsupported socket family %d", info.AddressFamily)
	}
}
