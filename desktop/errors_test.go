// SPDX-License-Identifier: Apache-2.0
//go:build !android && !ios && (linux || darwin || windows)

package desktop

import (
	"errors"
	"fmt"
	"testing"

	"github.com/krolbot/tunnly-tun/internal/engine"
)

func TestIsUnsupported(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{engine.ErrUnsupported, true},
		{fmt.Errorf("start auto: %w", engine.ErrUnsupported), true},
		{errors.New("UNSUPPORTED"), false},
		{engine.ErrBusy, false},
		{nil, false},
	} {
		if got := IsUnsupported(tc.err); got != tc.want {
			t.Errorf("IsUnsupported(%v) = %t, want %t", tc.err, got, tc.want)
		}
	}
}
