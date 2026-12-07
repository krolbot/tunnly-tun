// SPDX-License-Identifier: Apache-2.0
package engine

import (
	"context"
	"errors"
	"net/netip"
)

var (
	ErrConfig      = errors.New("CONFIG_INVALID")
	ErrStart       = errors.New("ENGINE_START_FAILED")
	ErrPacketIO    = errors.New("PACKET_IO_FAILED")
	ErrUnsupported = errors.New("UNSUPPORTED")
	ErrUnderlay    = errors.New("UNDERLAY_FAILED")
	ErrBusy        = errors.New("BUSY")
	ErrStopped     = errors.New("STOPPED")
	ErrUnconfirmed = errors.New("STOP_UNCONFIRMED")
	ErrNoNetwork   = errors.New("NETWORK_UNAVAILABLE")
	ErrTimeout     = errors.New("TIMEOUT")
	ErrCancelled   = errors.New("CANCELLED")
	ErrProbe       = errors.New("PROBE_FAILED")
	ErrNoCandidate = errors.New("NO_AVAILABLE_CANDIDATE")
	ErrPlanChange  = errors.New("NETWORK_PLAN_CHANGE_REQUIRED")
)

type NetworkPlan struct {
	Addresses     []string `json:"addresses"`
	Routes        []string `json:"routes"`
	DNS           []string `json:"dns"`
	SearchDomains []string `json:"searchDomains"`
	MTU           int      `json:"mtu"`
}

// Port is an attempt-owned view. Close unblocks reads and never closes the host tunnel.
type Port interface {
	ReadPacket([]byte) (int, error)
	WritePacket([]byte) error
	Close() error
}

// Underlay is immutable for one physical-network generation. Protect runs before use.
type Underlay interface {
	Protect(fd int) error
	Resolve(context.Context, string) ([]netip.Addr, error)
}

type Runtime interface{ Close() error }
