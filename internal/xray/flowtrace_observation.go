// SPDX-License-Identifier: Apache-2.0

package xray

import (
	"context"
	stderrors "errors"
	"io"
	stdnet "net"
	"syscall"

	"github.com/krolbot/tunnly-tun/internal/flowtrace"
	"github.com/xtls/xray-core/common/buf"
	xerrors "github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
)

const maxTraceDNSCopy = 64*1024 + 2

// traceErrorObserver receives failures published by Xray's public session seam.
type traceErrorObserver struct{ flow *flowtrace.Handle }

func (o traceErrorObserver) SubmitError(err error) {
	recordTraceFailure(o.flow, flowtrace.FailureOutboundProcess, err)
}

func recordTraceFailure(flow *flowtrace.Handle, stage flowtrace.FailureStage, err error) {
	if err == nil || stderrors.Is(err, context.Canceled) || stderrors.Is(err, io.EOF) || stderrors.Is(err, io.ErrClosedPipe) {
		return
	}
	flow.Failure(stage, traceFailureClass(err))
}

func traceFailureClass(err error) flowtrace.FailureClass {
	if cause := xerrors.Cause(err); cause != nil {
		err = cause
	}
	var dns *stdnet.DNSError
	if stderrors.As(err, &dns) {
		return flowtrace.FailureDNS
	}
	if stderrors.Is(err, context.DeadlineExceeded) {
		return flowtrace.FailureTimeout
	}
	var network stdnet.Error
	if stderrors.As(err, &network) && network.Timeout() {
		return flowtrace.FailureTimeout
	}
	switch {
	case stderrors.Is(err, syscall.ECONNREFUSED):
		return flowtrace.FailureRefused
	case stderrors.Is(err, syscall.ECONNRESET):
		return flowtrace.FailureReset
	case stderrors.Is(err, syscall.ENETUNREACH), stderrors.Is(err, syscall.EHOSTUNREACH):
		return flowtrace.FailureUnreachable
	case stderrors.Is(err, io.ErrUnexpectedEOF), stderrors.Is(err, io.ErrShortBuffer):
		return flowtrace.FailureIO
	default:
		return flowtrace.FailureOther
	}
}

func traceDNSDestination(destination xnet.Destination) bool {
	return destination.Port.Value() == 53 && traceNetwork(destination)
}

func traceNetwork(destination xnet.Destination) bool {
	return destination.Network == xnet.Network_TCP || destination.Network == xnet.Network_UDP
}

func observeTraceDNS(flow *flowtrace.Handle, content buf.MultiBuffer, uplink bool) {
	if !flow.DNSActive() {
		return
	}
	for _, part := range content {
		if part != nil {
			flow.ObserveDNS(part.Bytes(), uplink)
		}
	}
}

func copyTraceDNS(content buf.MultiBuffer) (parts [][]byte, dropped bool) {
	remaining := maxTraceDNSCopy
	for _, buffer := range content {
		if buffer == nil || buffer.Len() == 0 {
			continue
		}
		data := buffer.Bytes()
		if len(data) > remaining {
			data = data[:remaining]
			dropped = true
		}
		parts = append(parts, append([]byte(nil), data...))
		remaining -= len(data)
		if remaining == 0 {
			break
		}
	}
	return parts, dropped
}

func zeroTraceDNS(parts [][]byte) {
	for _, part := range parts {
		for i := range part {
			part[i] = 0
		}
	}
}
