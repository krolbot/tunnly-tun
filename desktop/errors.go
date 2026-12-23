// SPDX-License-Identifier: Apache-2.0
//go:build !android && !ios && (linux || darwin || windows)

package desktop

import (
	"errors"

	"github.com/krolbot/tunnly-tun/internal/engine"
)

// IsUnsupported reports the SDK's unsupported-operation sentinel, including wrapped errors.
func IsUnsupported(err error) bool { return errors.Is(err, engine.ErrUnsupported) }
