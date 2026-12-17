// SPDX-License-Identifier: Apache-2.0
//go:build !android && !ios && (linux || darwin || windows)

// Package desktop connects the shared session to system TUN devices and
// binds gateway traffic to a physical network selected by the host.
package desktop

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

// Link is an immutable snapshot. Replace it when the physical network changes.
type Link struct {
	name    string
	index   int
	servers []netip.AddrPort
}

// NewLink takes actual upstream DNS addresses, not a local resolver stub.
func NewLink(index int, servers []netip.Addr) (*Link, error) {
	if index <= 0 || len(servers) == 0 || len(servers) > 3 {
		return nil, errors.New("invalid physical link")
	}
	iface, err := net.InterfaceByIndex(index)
	if err != nil {
		return nil, err
	}
	if iface.Name == "" || iface.Flags&net.FlagUp == 0 {
		return nil, errors.New("interface unavailable")
	}
	l := &Link{name: iface.Name, index: index}
	for _, server := range servers {
		ip := server.Unmap()
		if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() || ip.Zone() != "" || (ip.IsLoopback() && iface.Flags&net.FlagLoopback == 0) {
			return nil, errors.New("invalid physical DNS address")
		}
		if ip.Is6() && ip.IsLinkLocalUnicast() {
			ip = ip.WithZone(iface.Name)
		}
		l.servers = append(l.servers, netip.AddrPortFrom(ip, 53))
	}
	return l, nil
}
func (l *Link) Protect(fd int) bool {
	if l == nil || fd < 0 || l.index <= 0 || l.name == "" {
		return false
	}
	iface, err := net.InterfaceByIndex(l.index)
	return err == nil && iface.Name == l.name && iface.Flags&net.FlagUp != 0 && l.bind(fd) == nil
}
func (l *Link) control(_, _ string, raw syscall.RawConn) error {
	var ok bool
	if err := raw.Control(func(fd uintptr) { ok = l.Protect(int(fd)) }); err != nil {
		return err
	}
	if !ok {
		return errors.New("physical socket binding failed")
	}
	return nil
}

// Resolve queries A and AAAA concurrently within the session's 3s budget.
// A truncated UDP answer must retry over the same protected path using TCP.
func (l *Link) Resolve(host string) string {
	if l == nil || host == "" {
		return ""
	}
	name := dns.Fqdn(host)
	if _, ok := dns.IsDomainName(name); !ok {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	a := make(chan []string, 1)
	go func() { a <- l.lookup(ctx, name, dns.TypeA) }()
	v6 := l.lookup(ctx, name, dns.TypeAAAA)
	return strings.Join(append(<-a, v6...), "\n")
}
func (l *Link) lookup(ctx context.Context, name string, typ uint16) []string {
	q := new(dns.Msg).SetQuestion(name, typ)
	for i, server := range l.servers {
		deadline, _ := ctx.Deadline()
		attempt, cancel := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(l.servers)-i))
		client := dns.Client{Net: "udp", Dialer: &net.Dialer{Control: l.control}}
		msg, _, err := client.ExchangeContext(attempt, q, server.String())
		if err == nil && msg.Truncated {
			client.Net = "tcp"
			msg, _, err = client.ExchangeContext(attempt, q, server.String())
		}
		cancel()
		if err != nil || !msg.Response || msg.Truncated || msg.Opcode != dns.OpcodeQuery || !slices.Equal(msg.Question, q.Question) {
			continue
		}
		if msg.Rcode == dns.RcodeNameError {
			return nil
		}
		if msg.Rcode != dns.RcodeSuccess {
			continue
		}
		return addresses(msg.Answer, name, typ)
	}
	return nil
}
func addresses(records []dns.RR, name string, typ uint16) []string {
	for hops := 0; hops < 16; hops++ {
		var results []string
		var alias string
		for _, record := range records {
			h := record.Header()
			if h.Class != dns.ClassINET || !strings.EqualFold(name, h.Name) {
				continue
			}
			switch r := record.(type) {
			case *dns.CNAME:
				alias = r.Target
			case *dns.A:
				if typ == dns.TypeA {
					results = append(results, r.A.String())
				}
			case *dns.AAAA:
				if typ == dns.TypeAAAA {
					results = append(results, r.AAAA.String())
				}
			}
			if len(results) == 8 {
				break
			}
		}
		if alias == "" {
			return results
		}
		name = alias
	}
	return nil
}
