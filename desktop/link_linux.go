// SPDX-License-Identifier: Apache-2.0
//go:build linux && !android

package desktop

import "golang.org/x/sys/unix"

func (l *Link) bind(fd int) error {
	return unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, l.name)
}
