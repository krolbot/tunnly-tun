// SPDX-License-Identifier: Apache-2.0
package xray

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/proxy/loopback"
	"github.com/xtls/xray-core/transport"
)

func validateLoopback(tag string, raw, stream json.RawMessage) error {
	if len(stream) != 0 && string(stream) != "null" {
		return unsupported("loopback stream settings")
	}
	var settings struct{ InboundTag string }
	if strings.TrimSpace(tag) == "" || json.Unmarshal(raw, &settings) != nil || strings.TrimSpace(settings.InboundTag) == "" {
		return configError("loopback tags")
	}
	return validateManagedRawSettings(raw, map[string]bool{"inboundtag": true}, "loopback")
}

// The native loopback handler re-enters the dispatcher synchronously. Guard it
// before any handler starts; re-adding the same tag keeps native routing intact.
func guardLoopbacks(ctx context.Context, instance *core.Instance, config *core.Config) error {
	loopbackType := serial.ToTypedMessage(&loopback.Config{}).Type
	for _, entry := range config.Outbound {
		if entry.ProxySettings == nil || entry.ProxySettings.Type != loopbackType {
			continue
		}
		manager, ok := instance.GetFeature(outbound.ManagerType()).(outbound.Manager)
		if !ok {
			return configError("loopback outbound manager")
		}
		handler := manager.GetHandler(entry.Tag)
		if handler == nil {
			return configError("loopback outbound handler")
		}
		if err := manager.RemoveHandler(ctx, entry.Tag); err != nil {
			return configError("loopback handler removal")
		}
		if err := manager.AddHandler(ctx, guardedLoopback{handler}); err != nil {
			return configError("loopback handler installation")
		}
	}
	return nil
}

type loopbackHop struct{}

type guardedLoopback struct{ outbound.Handler }

func (h guardedLoopback) Dispatch(ctx context.Context, link *transport.Link) {
	if ctx.Value(loopbackHop{}) != nil {
		common.Interrupt(link.Reader)
		_ = common.Close(link.Writer)
		return
	}
	h.Handler.Dispatch(context.WithValue(ctx, loopbackHop{}, true), link)
}
