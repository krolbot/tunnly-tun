// SPDX-License-Identifier: Apache-2.0
package awg

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"sync"

	"github.com/krolbot/tunnly-tun/internal/engine"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

const probeNIC tcpip.NICID = 1

// probeStack connects an in-process TCP stack to the same packet port used by
// the normal AWG runtime. Read directly from the synchronized gVisor link queue:
// no asynchronous send into a TUN device channel during shutdown.
type probeStack struct {
	stack  *stack.Stack
	link   *channel.Endpoint
	mu     sync.Mutex // fences inbound injection against teardown
	closed bool
}

func newProbeStack(addresses []netip.Addr, mtu int) (*probeStack, error) {
	if mtu < 576 || mtu > 65535 || len(addresses) == 0 {
		return nil, engine.ErrConfig
	}
	p := &probeStack{
		stack: stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}}),
		link:  channel.New(64, uint32(mtu), ""),
	}
	if err := p.stack.CreateNIC(probeNIC, p.link); err != nil {
		_ = p.Close()
		return nil, fmt.Errorf("%w: probe interface: %s", engine.ErrStart, err)
	}
	for _, ip := range addresses {
		addr := tcpip.AddrFromSlice(ip.AsSlice())
		if err := p.stack.AddProtocolAddress(probeNIC, tcpip.ProtocolAddress{Protocol: probeProtocol(ip), AddressWithPrefix: addr.WithPrefix()}, stack.AddressProperties{}); err != nil {
			_ = p.Close()
			return nil, fmt.Errorf("%w: probe address: %s", engine.ErrConfig, err)
		}
	}
	p.stack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: probeNIC}, {Destination: header.IPv6EmptySubnet, NIC: probeNIC}})
	return p, nil
}

func probeProtocol(ip netip.Addr) tcpip.NetworkProtocolNumber {
	if ip.Is4() {
		return ipv4.ProtocolNumber
	}
	return ipv6.ProtocolNumber
}

func probeAddress(ap netip.AddrPort) tcpip.FullAddress {
	return tcpip.FullAddress{NIC: probeNIC, Addr: tcpip.AddrFromSlice(ap.Addr().AsSlice()), Port: ap.Port()}
}

func (p *probeStack) dial(ctx context.Context, ap netip.AddrPort) (*gonet.TCPConn, error) {
	return gonet.DialContextTCP(ctx, p.stack, probeAddress(ap), probeProtocol(ap.Addr()))
}

func (p *probeStack) ReadPacket(b []byte) (int, error) {
	pkt := p.link.ReadContext(context.Background()) // Close wakes the blocked reader.
	if pkt == nil {
		return 0, io.ErrClosedPipe
	}
	defer pkt.DecRef()
	view := pkt.ToView()
	defer view.Release()
	if view.Size() > len(b) {
		return 0, io.ErrShortBuffer
	}
	return copy(b, view.AsSlice()), nil
}

func (p *probeStack) WritePacket(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	var protocol tcpip.NetworkProtocolNumber
	switch header.IPVersion(b) {
	case header.IPv4Version:
		protocol = ipv4.ProtocolNumber
	case header.IPv6Version:
		protocol = ipv6.ProtocolNumber
	default:
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return io.ErrClosedPipe
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	defer pkt.DecRef()
	p.link.InjectInbound(protocol, pkt)
	return nil
}

func (p *probeStack) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.closed {
		p.closed = true
		p.link.Close()
		p.stack.Destroy()
	}
	return nil
}

var _ engine.Port = (*probeStack)(nil)
