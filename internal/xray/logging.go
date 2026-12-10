// SPDX-License-Identifier: Apache-2.0
package xray

import (
	"github.com/krolbot/tunnly-tun/internal/diagnostics"
	applog "github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/common"
	clog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
)

// Keep this private value distinct from Xray's public handler types.
const journalLogType applog.LogType = 1000

func init() {
	common.Must(applog.RegisterHandlerCreator(journalLogType, func(applog.LogType, applog.HandlerCreatorOptions) (clog.Handler, error) {
		return xrayLogHandler{runtime: owner.Load()}, nil
	}))
}

func configureLogging(config *core.Config) error {
	for i, app := range config.App {
		instance, err := app.GetInstance()
		if err != nil {
			return configError("Xray logging")
		}
		logConfig, ok := instance.(*applog.Config)
		if !ok {
			continue
		}
		logConfig.AccessLogType = journalLogType
		logConfig.AccessLogPath = ""
		logConfig.ErrorLogType = journalLogType
		logConfig.ErrorLogPath = ""
		logConfig.ErrorLogLevel = clog.Severity_Debug
		logConfig.EnableDnsLog = true
		config.App[i] = serial.ToTypedMessage(logConfig)
		return nil
	}
	return configError("Xray logging")
}

type xrayLogHandler struct{ runtime *Runtime }

func (h xrayLogHandler) Handle(message clog.Message) {
	if h.runtime == nil || h.runtime.closed.Load() || owner.Load() != h.runtime {
		return
	}
	raw := message
	if masked, ok := message.(*applog.MaskedMsgWrapper); ok {
		raw = masked.Message
	}
	level, kind := "debug", "native"
	switch entry := raw.(type) {
	case *clog.AccessMessage:
		kind = "access"
	case *clog.DNSLog:
		kind = "dns"
	case *clog.GeneralMessage:
		switch entry.Severity {
		case clog.Severity_Error:
			level = "error"
		case clog.Severity_Warning:
			level = "warning"
		case clog.Severity_Info:
			level = "info"
		}
	default:
		return
	}
	emitter := diagnostics.FromContext(h.runtime.ctx)
	if emitter.Enabled(level) {
		emitter.Emit(level, kind, message.String())
	}
}
