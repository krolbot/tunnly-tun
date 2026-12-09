// SPDX-License-Identifier: Apache-2.0
package awg

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/krolbot/tunnly-tun/internal/engine"
)

type protectedBind struct {
	underlay   engine.Underlay
	mu         sync.Mutex
	v4, v6     *net.UDPConn
	closeErr   error
	listen     func(network string, port int) (*net.UDPConn, int, error)
	candidates map[string][]netip.AddrPort
}

func (b *protectedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.v4 != nil || b.v6 != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	listen := b.listen
	if listen == nil {
		listen = b.listenProtected
	}
	v4, actual, err := listen("udp4", int(port))
	if err != nil {
		return nil, 0, err
	}
	v6, _, err := listen("udp6", actual)
	if err != nil && !errors.Is(err, syscall.EAFNOSUPPORT) {
		if closeErr := v4.Close(); closeErr != nil {
			b.closeErr = closeErr
			return nil, 0, errors.Join(err, closeErr)
		}
		return nil, 0, err
	}
	b.v4, b.v6 = v4, v6
	fns := []conn.ReceiveFunc{receiveUDP(v4)}
	if v6 != nil {
		fns = append(fns, receiveUDP(v6))
	}
	return fns, uint16(actual), nil
}

func (b *protectedBind) listenProtected(network string, port int) (*net.UDPConn, int, error) {
	var protectErr error
	listener := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		return raw.Control(func(fd uintptr) { protectErr = b.underlay.Protect(int(fd)) })
	}}
	packet, err := listener.ListenPacket(context.Background(), network, ":"+strconv.Itoa(port))
	if err != nil {
		return nil, 0, err
	}
	if protectErr != nil {
		_ = packet.Close()
		return nil, 0, protectErr
	}
	udp, ok := packet.(*net.UDPConn)
	if !ok {
		_ = packet.Close()
		return nil, 0, errors.New("unexpected UDP socket")
	}
	return udp, udp.LocalAddr().(*net.UDPAddr).Port, nil
}

func receiveUDP(socket *net.UDPConn) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
		if len(packets) == 0 || len(sizes) == 0 || len(endpoints) == 0 {
			return 0, errors.New("empty UDP batch")
		}
		n, address, err := socket.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			return 0, err
		}
		sizes[0], endpoints[0] = n, protectedEndpoint{AddrPort: address}
		return 1, nil
	}
}

func (b *protectedBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.v4 != nil {
		b.closeErr = b.v4.Close()
		b.v4 = nil
	}
	if b.v6 != nil {
		if closeErr := b.v6.Close(); b.closeErr == nil {
			b.closeErr = closeErr
		}
		b.v6 = nil
	}
	return b.closeErr
}

func (b *protectedBind) SetMark(uint32) error { return nil }
func (b *protectedBind) BatchSize() int       { return 1 }

func (b *protectedBind) Send(bufs [][]byte, endpoint conn.Endpoint) error {
	b.mu.Lock()
	v4, v6 := b.v4, b.v6
	b.mu.Unlock()
	destination, port := endpoint.DstIP(), endpointPort(endpoint)
	if endpoint, ok := endpoint.(*failoverEndpoint); ok {
		address := endpoint.nextDestination()
		destination, port = address.Addr(), address.Port()
	}
	socket := v4
	if destination.Is6() {
		socket = v6
	}
	if socket == nil {
		return net.ErrClosed
	}
	address := net.UDPAddrFromAddrPort(netip.AddrPortFrom(destination, port))
	for _, packet := range bufs {
		if _, err := socket.WriteToUDP(packet, address); err != nil {
			return err
		}
	}
	return nil
}

func endpointPort(endpoint conn.Endpoint) uint16 {
	if endpoint, ok := endpoint.(protectedEndpoint); ok {
		return endpoint.Port()
	}
	if endpoint, ok := endpoint.(*protectedEndpoint); ok {
		return endpoint.Port()
	}
	_, port, _ := net.SplitHostPort(endpoint.DstToString())
	parsed, _ := strconv.ParseUint(port, 10, 16)
	return uint16(parsed)
}

func (b *protectedBind) ParseEndpoint(value string) (conn.Endpoint, error) {
	if candidates := b.candidates[value]; len(candidates) > 1 {
		return &failoverEndpoint{candidates: candidates}, nil
	}
	endpoint, err := netip.ParseAddrPort(value)
	if err != nil {
		return nil, err
	}
	return protectedEndpoint{AddrPort: endpoint}, nil
}

type protectedEndpoint struct{ netip.AddrPort }

func (protectedEndpoint) ClearSrc()             {}
func (e protectedEndpoint) SrcToString() string { return "" }
func (e protectedEndpoint) DstToString() string { return e.AddrPort.String() }
func (e protectedEndpoint) DstToBytes() []byte  { value, _ := e.AddrPort.MarshalBinary(); return value }
func (e protectedEndpoint) DstIP() netip.Addr   { return e.Addr() }
func (e protectedEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

type failoverEndpoint struct {
	mu         sync.Mutex
	candidates []netip.AddrPort
	next       int
}

func (e *failoverEndpoint) nextDestination() netip.AddrPort {
	e.mu.Lock()
	defer e.mu.Unlock()
	destination := e.candidates[e.next]
	e.next = (e.next + 1) % len(e.candidates)
	return destination
}

func (e *failoverEndpoint) destination() netip.AddrPort {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.candidates[e.next]
}

func (*failoverEndpoint) ClearSrc()             {}
func (*failoverEndpoint) SrcToString() string   { return "" }
func (e *failoverEndpoint) DstToString() string { return e.destination().String() }
func (e *failoverEndpoint) DstToBytes() []byte {
	value, _ := e.destination().MarshalBinary()
	return value
}
func (e *failoverEndpoint) DstIP() netip.Addr { return e.destination().Addr() }
func (*failoverEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

var _ conn.Bind = (*protectedBind)(nil)
