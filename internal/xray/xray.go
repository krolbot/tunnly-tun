// SPDX-License-Identifier: Apache-2.0
package xray

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/krolbot/tunnly-tun/internal/diagnostics"
	"github.com/krolbot/tunnly-tun/internal/engine"
	"github.com/krolbot/tunnly-tun/internal/flowtrace"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	clog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	routingsession "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/infra/conf"
	_ "github.com/xtls/xray-core/main/distro/all"
	tun "github.com/xtls/xray-core/proxy/tun"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
)

// Profile is an Xray JSON profile prepared for a host-owned packet tunnel.
type Profile struct {
	raw             []byte
	assets          string
	inbound         inbound
	balancers       map[string][]string
	fallbacks       map[string]string
	managed         string
	managedFallback string
	uncertainIP     bool
	protocols       map[string]string
	order           map[string]int
}

type inbound struct {
	tag       string
	level     uint32
	addresses []netip.Addr
	sniffing  session.SniffingRequest
}

type rawProfile struct {
	Inbounds []json.RawMessage `json:"inbounds"`
}

type rawInbound struct {
	Protocol string          `json:"protocol"`
	Tag      string          `json:"tag"`
	Settings json.RawMessage `json:"settings"`
	Sniffing *rawSniffing    `json:"sniffing"`
}

type rawTunSettings struct {
	Gateway   []string `json:"gateway"`
	UserLevel uint32   `json:"userLevel"`
}

type rawSniffing struct {
	Enabled         bool     `json:"enabled"`
	DestOverride    []string `json:"destOverride"`
	DomainsExcluded []string `json:"domainsExcluded"`
	IPsExcluded     []string `json:"ipsExcluded"`
	MetadataOnly    bool     `json:"metadataOnly"`
	RouteOnly       bool     `json:"routeOnly"`
}

// Prepare parses a native Xray profile and replaces its TUN inbound with the
// host-owned packet adapter used by Start.
func Prepare(raw, assets string) (*Profile, error) {
	var document map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &document); err != nil {
		return nil, configError("invalid JSON")
	}
	// Match Xray's case-insensitive top-level field decoding, without ambiguous aliases.
	fields := make(map[string]json.RawMessage, len(document))
	for key, value := range document {
		key = strings.ToLower(key)
		if _, present := fields[key]; present {
			return nil, configError("ambiguous top-level fields")
		}
		fields[key] = value
	}
	document = fields
	if err := validateOutbounds(document); err != nil {
		return nil, err
	}
	if err := validateDNS(document["dns"]); err != nil {
		return nil, err
	}
	var profile rawProfile
	if err := json.Unmarshal(document["inbounds"], &profile.Inbounds); err != nil {
		return nil, configError("invalid inbounds")
	}
	if assets != "" {
		info, err := os.Stat(assets)
		if err != nil || !info.IsDir() {
			return nil, configError("asset directory unavailable")
		}
		assets, err = filepath.Abs(assets)
		if err != nil {
			return nil, configError("asset directory unavailable")
		}
	}

	var meta inbound
	for _, rawInboundJSON := range profile.Inbounds {
		var item rawInbound
		if json.Unmarshal(rawInboundJSON, &item) != nil {
			return nil, configError("invalid inbound")
		}
		if !strings.EqualFold(item.Protocol, "tun") {
			return nil, unsupported("additional inbound")
		}
		if meta.tag != "" {
			return nil, configError("multiple TUN inbounds")
		}
		parsed, err := parseInbound(item)
		if err != nil {
			return nil, err
		}
		meta = parsed
	}
	if meta.tag == "" {
		return nil, configError("TUN inbound missing")
	}
	// Xray's TUN inbound would open its own device. Only the packet stack below
	// should run when a host already owns the interface.
	document["inbounds"] = json.RawMessage(`[]`)
	for _, key := range []string{"api", "reverse", "metrics"} {
		if len(document[key]) > 0 && string(document[key]) != "null" {
			return nil, unsupported("server feature")
		}
	}
	for _, key := range []string{"env", "transport"} {
		if value := document[key]; len(value) != 0 && string(value) != "null" {
			return nil, unsupported("global Xray configuration")
		}
	}
	var routingConfig struct {
		Balancers []struct {
			Tag         string
			Selector    []string
			FallbackTag string
		}
		Rules  []json.RawMessage
		Script json.RawMessage
	}
	if v := document["routing"]; len(v) > 0 && json.Unmarshal(v, &routingConfig) != nil {
		return nil, configError("routing")
	}
	balancers := make(map[string][]string)
	fallbacks := make(map[string]string)
	managed := ""
	uncertainIP := false
	// A conditional rule may precede the normal tail. The native router gates
	// each AUTO target below, so we never skip a matching direct exception.
	if len(routingConfig.Script) == 0 || string(routingConfig.Script) == "null" {
	rules:
		for _, raw := range routingConfig.Rules {
			var rule struct {
				Type, BalancerTag, OutboundTag string
				InboundTag                     []string
				Network                        *conf.NetworkList
			}
			var fields map[string]json.RawMessage
			if json.Unmarshal(raw, &rule) != nil || json.Unmarshal(raw, &fields) != nil {
				managed = ""
				break
			}
			if len(rule.InboundTag) > 0 && !slices.Contains(rule.InboundTag, meta.tag) {
				continue
			}
			if !slices.Contains(rule.Network.Build(), xnet.Network_TCP) {
				continue
			}
			// With routeOnly the original IP can still win an earlier IP rule
			// after sniffing supplies a domain used only for routing.
			if meta.sniffing.Enabled && meta.sniffing.RouteOnly {
				for key := range fields {
					if strings.EqualFold(key, "ip") {
						uncertainIP = true
					}
				}
			}
			// The probe has no TUN source/user/local metadata. Such an earlier
			// rule can win for a real flow even when PickRoute misses it here.
			for key := range fields {
				switch strings.ToLower(key) {
				case "sourceip", "source", "sourceport", "localip", "localport", "user", "attrs", "vlessroute", "process", "localos":
					managed = ""
					break rules
				case "protocol":
					var protocols []string
					if json.Unmarshal(fields[key], &protocols) != nil || len(protocols) != 1 || !strings.EqualFold(protocols[0], "bittorrent") {
						managed = ""
						break rules
					}
				}
			}
			unconditional := rule.Type == "field"
			for key := range fields {
				switch strings.ToLower(key) {
				case "type", "inboundtag", "network", "balancertag", "outboundtag", "ruletag":
				default:
					unconditional = false
				}
			}
			if unconditional {
				if rule.OutboundTag == "" {
					managed = rule.BalancerTag
				}
				break
			}
		}
	}
	protocols := make(map[string]string)
	order := make(map[string]int)
	var outbounds []struct{ Tag, Protocol string }
	if err := json.Unmarshal(document["outbounds"], &outbounds); err != nil {
		return nil, configError("outbounds")
	}
	for i, outbound := range outbounds {
		protocols[outbound.Tag] = outbound.Protocol
		order[outbound.Tag] = i
	}
	for _, raw := range routingConfig.Rules {
		var rule struct {
			BalancerTag string
			InboundTag  []string
		}
		if json.Unmarshal(raw, &rule) != nil || rule.BalancerTag == "" || (len(rule.InboundTag) > 0 && !slices.Contains(rule.InboundTag, meta.tag)) {
			continue
		}
		for _, b := range routingConfig.Balancers {
			if b.Tag == rule.BalancerTag {
				balancers[b.Tag] = b.Selector
				fallbacks[b.Tag] = b.FallbackTag
			}
		}
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		return nil, configError("invalid JSON")
	}
	if hasManagedTransport(document) {
		// Build only outbounds here; routing may need the host's geo assets,
		// whose process-wide location is installed only by the active runtime.
		outboundJSON := append([]byte(`{"outbounds":`), document["outbounds"]...)
		config, err := core.LoadConfig("json", bytes.NewReader(append(outboundJSON, '}')))
		if err != nil {
			return nil, configError("managed transport configuration")
		}
		if err := prepareManagedTransports(config, false); err != nil {
			return nil, err
		}
	}
	if _, ok := balancers[managed]; !ok {
		managed = ""
	}
	managedFallback := ""
	if fallback := fallbacks[managed]; fallback != "" {
		if protocols[fallback] == "loopback" && safeLoopbackFallback(fallback, meta.tag, document["outbounds"], routingConfig.Rules, routingConfig.Balancers, balancers[managed]) {
			managedFallback = fallback
		} else {
			managed = ""
		}
	}
	if managed != "" {
		for _, group := range routingConfig.Balancers {
			if group.Tag == managed {
				continue
			}
			if (managedFallback != "" && group.FallbackTag == managedFallback) ||
				slices.ContainsFunc(balancers[managed], func(normal string) bool { return strings.HasPrefix(group.FallbackTag, normal) }) {
				managed = ""
				break
			}
			for _, prefix := range group.Selector {
				if (managedFallback != "" && strings.HasPrefix(managedFallback, prefix)) ||
					slices.ContainsFunc(balancers[managed], func(normal string) bool {
						return strings.HasPrefix(prefix, normal) || strings.HasPrefix(normal, prefix)
					}) {
					managed = ""
					break
				}
			}
			if managed == "" {
				break
			}
		}
	}
	if managed != "" {
		for _, raw := range routingConfig.Rules {
			var rule struct {
				OutboundTag string
				InboundTag  []string
				Network     *conf.NetworkList
			}
			_ = json.Unmarshal(raw, &rule)
			// An earlier rule may name the loopback directly. PickRoute's
			// outbound tag alone cannot distinguish it from Normal's fallback.
			if managedFallback != "" && rule.OutboundTag == managedFallback &&
				(len(rule.InboundTag) == 0 || slices.Contains(rule.InboundTag, meta.tag)) &&
				slices.Contains(rule.Network.Build(), xnet.Network_TCP) {
				managed = ""
				break
			}
			if slices.ContainsFunc(balancers[managed], func(prefix string) bool { return strings.HasPrefix(rule.OutboundTag, prefix) }) {
				managed = ""
				break
			}
		}
	}
	return &Profile{raw: encoded, assets: assets, inbound: meta, balancers: balancers, fallbacks: fallbacks, managed: managed, managedFallback: managedFallback, uncertainIP: uncertainIP, protocols: protocols, order: order}, nil
}

// A fallback is manageable only when its first TCP redispatch unconditionally
// reaches a disjoint proxy-only group; that group's direct fallback stays Xray-owned.
func safeLoopbackFallback(tag, primaryInbound string, rawOutbounds json.RawMessage, rules []json.RawMessage, balancers []struct {
	Tag         string
	Selector    []string
	FallbackTag string
}, primary []string) bool {
	var outbounds []struct {
		Tag, Protocol string
		Settings      struct{ InboundTag string }
	}
	if json.Unmarshal(rawOutbounds, &outbounds) != nil {
		return false
	}
	var inbound string
	for _, item := range outbounds {
		if item.Tag == tag {
			inbound = item.Settings.InboundTag
		}
	}
	if inbound == "" || inbound == primaryInbound {
		return false
	}
	for _, raw := range rules {
		var rule struct {
			Type, BalancerTag string
			InboundTag        []string
			Network           *conf.NetworkList
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &rule) != nil || json.Unmarshal(raw, &fields) != nil {
			return false
		}
		if len(rule.InboundTag) > 0 && !slices.Contains(rule.InboundTag, inbound) {
			continue
		}
		if !slices.Contains(rule.Network.Build(), xnet.Network_TCP) {
			continue
		}
		if rule.Type != "field" || len(rule.InboundTag) != 1 || rule.InboundTag[0] != inbound || rule.BalancerTag == "" {
			return false
		}
		for key := range fields {
			switch strings.ToLower(key) {
			case "type", "inboundtag", "network", "balancertag", "ruletag":
			default:
				return false
			}
		}
		for _, group := range balancers {
			if group.Tag != rule.BalancerTag || group.Tag == "" || group.Tag == tag {
				continue
			}
			if group.FallbackTag != "" {
				var direct bool
				for _, outbound := range outbounds {
					if outbound.Tag == group.FallbackTag && outbound.Protocol == "freedom" {
						direct = true
					}
				}
				if !direct {
					return false
				}
			}
			matched := 0
			for _, outbound := range outbounds {
				if !slices.ContainsFunc(group.Selector, func(prefix string) bool { return strings.HasPrefix(outbound.Tag, prefix) }) {
					continue
				}
				if outbound.Tag == tag || slices.ContainsFunc(primary, func(prefix string) bool { return strings.HasPrefix(outbound.Tag, prefix) }) {
					return false
				}
				switch outbound.Protocol {
				case "vless", "vmess", "trojan", "shadowsocks", "socks", "http":
					matched++
				default:
					return false
				}
			}
			return matched > 0
		}
		return false
	}
	return false
}

func validateOutbounds(document map[string]json.RawMessage) error {
	var outbounds []struct {
		Protocol       string          `json:"protocol"`
		Tag            string          `json:"tag"`
		StreamSettings json.RawMessage `json:"streamSettings"`
		Settings       json.RawMessage `json:"settings"`
		SendThrough    string
	}
	if err := json.Unmarshal(document["outbounds"], &outbounds); err != nil || len(outbounds) == 0 {
		return configError("outbound missing")
	}
	for _, outbound := range outbounds {
		switch outbound.Protocol {
		case "freedom", "blackhole", "dns", "vless", "vmess", "trojan", "shadowsocks", "socks", "http":
		case "loopback":
			if err := validateLoopback(outbound.Tag, outbound.Settings, outbound.StreamSettings); err != nil {
				return err
			}
		default:
			return unsupported("outbound transport")
		}
		if outbound.SendThrough != "" {
			return unsupported("source address override")
		}
		if outbound.Protocol == "freedom" && len(outbound.Settings) > 0 {
			var settings struct{ FinalRules []json.RawMessage }
			if json.Unmarshal(outbound.Settings, &settings) != nil {
				return configError("freedom settings")
			}
			if len(settings.FinalRules) != 0 {
				return unsupported("freedom final rules use system DNS")
			}
		}
		if len(outbound.StreamSettings) != 0 && string(outbound.StreamSettings) != "null" {
			var stream struct {
				Network   string
				Sockopt   map[string]json.RawMessage
				FinalMask json.RawMessage
			}
			if json.Unmarshal(outbound.StreamSettings, &stream) != nil {
				return configError("stream settings")
			}
			switch stream.Network {
			case "", "tcp", "raw", "ws", "websocket", "httpupgrade", "xhttp", "splithttp", "grpc":
			default:
				return unsupported("outbound transport network")
			}
			if len(stream.FinalMask) != 0 && string(stream.FinalMask) != "null" {
				return unsupported("transport masks require a separate underlay audit")
			}
			for k, value := range stream.Sockopt {
				switch strings.ToLower(k) {
				case "interface", "mark", "customsockopt", "customsockopts", "dialerproxy":
					return unsupported("socket path override")
				case "addressportstrategy":
					return unsupported("SRV/TXT lookup uses system DNS")
				case "domainstrategy":
					var strategy string
					if json.Unmarshal(value, &strategy) != nil {
						return configError("socket domain strategy")
					}
					if outbound.Protocol != "freedom" && strategy != "" && !strings.EqualFold(strategy, "AsIs") {
						return unsupported("proxy gateway DNS must use the host underlay")
					}
				}
			}
			if err := validateManagedRawStream(stream.Network, outbound.StreamSettings); err != nil {
				return err
			}
		}
	}
	return nil
}

func hasManagedTransport(document map[string]json.RawMessage) bool {
	var outbounds []struct {
		StreamSettings json.RawMessage `json:"streamSettings"`
	}
	if json.Unmarshal(document["outbounds"], &outbounds) != nil {
		return false
	}
	for _, outbound := range outbounds {
		var stream struct{ Network string }
		if json.Unmarshal(outbound.StreamSettings, &stream) == nil {
			switch strings.ToLower(stream.Network) {
			case "xhttp", "splithttp", "grpc":
				return true
			}
		}
	}
	return false
}

func validateManagedRawStream(network string, raw json.RawMessage) error {
	if network = strings.ToLower(network); network != "xhttp" && network != "splithttp" && network != "grpc" {
		return nil
	}
	var stream map[string]json.RawMessage
	if json.Unmarshal(raw, &stream) != nil {
		return configError("stream settings")
	}
	fields := make(map[string]json.RawMessage, len(stream))
	for key, value := range stream {
		key = strings.ToLower(key)
		if _, present := fields[key]; present {
			return configError("ambiguous stream settings")
		}
		fields[key] = value
	}
	var security string
	if json.Unmarshal(fields["security"], &security) != nil || !strings.EqualFold(security, "tls") {
		return unsupported("managed transport requires TLS")
	}
	if value := fields["realitysettings"]; len(value) != 0 && string(value) != "null" {
		return unsupported("managed transport REALITY")
	}
	if value := fields["finalmask"]; len(value) != 0 && string(value) != "null" {
		return unsupported("transport masks require a separate underlay audit")
	}
	if err := validateManagedRawTLS(fields["tlssettings"], network != "grpc"); err != nil {
		return err
	}
	for _, forbidden := range []string{"tcpsettings", "rawsettings", "wssettings", "httpupgradesettings", "kcpsettings", "quicsettings", "hysteriaSettings", "masquesettings", "xdrivesettings"} {
		if value := fields[strings.ToLower(forbidden)]; len(value) != 0 && string(value) != "null" {
			return unsupported("managed transport option")
		}
	}
	if socket := fields["sockopt"]; len(socket) > 0 && string(socket) != "null" {
		if err := validateManagedRawSettings(socket, map[string]bool{"domainstrategy": true}, "managed socket"); err != nil {
			return err
		}
	}
	if network == "grpc" {
		if len(fields["xhttpsettings"]) != 0 || len(fields["splithttpsettings"]) != 0 {
			return unsupported("gRPC with XHTTP settings")
		}
		return validateManagedRawSettings(fields["grpcsettings"], map[string]bool{"authority": true, "servicename": true, "multimode": true}, "gRPC")
	}
	if len(fields["grpcsettings"]) != 0 {
		return unsupported("XHTTP with gRPC settings")
	}
	if len(fields["xhttpsettings"]) != 0 && len(fields["splithttpsettings"]) != 0 {
		return configError("ambiguous XHTTP settings")
	}
	settings := fields["xhttpsettings"]
	if len(settings) == 0 {
		settings = fields["splithttpsettings"]
	}
	if len(settings) != 0 && string(settings) != "null" {
		if err := validateRawXHTTPSettings(settings, true); err != nil {
			return err
		}
	}
	var config struct{ Mode string }
	if len(settings) != 0 && string(settings) != "null" && json.Unmarshal(settings, &config) != nil {
		return configError("XHTTP settings")
	}
	switch config.Mode {
	case "", "auto", "packet-up", "stream-up", "stream-one":
		return nil
	default:
		return unsupported("XHTTP mode")
	}
}

func validateManagedRawTLS(raw json.RawMessage, xhttp bool) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var settings map[string]json.RawMessage
	if json.Unmarshal(raw, &settings) != nil {
		return configError("managed transport TLS settings")
	}
	for key, value := range settings {
		switch strings.ToLower(key) {
		case "fingerprint":
			var fingerprint string
			if json.Unmarshal(value, &fingerprint) != nil {
				return configError("TLS fingerprint")
			}
			if fingerprint != "" && (!xhttp || !supportedXHTTPFingerprint(strings.ToLower(fingerprint))) {
				return unsupported("TLS fingerprint")
			}
		case "echsockopt":
			return unsupported("managed transport ECH")
		case "alpn":
			var protocols []string
			if json.Unmarshal(value, &protocols) != nil {
				return configError("TLS ALPN")
			}
			if !managedH2ALPN(protocols, xhttp) {
				return unsupported("managed transport TLS ALPN")
			}
		}
	}
	return nil
}

func validateRawXHTTPSettings(raw json.RawMessage, outer bool) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return configError("XHTTP settings")
	}
	seen := make(map[string]bool, len(fields))
	for name, value := range fields {
		key := strings.ToLower(name)
		if seen[key] {
			return configError("ambiguous XHTTP settings")
		}
		seen[key] = true
		switch key {
		case "host", "path", "mode", "headers", "xpaddingbytes", "xpaddingobfsmode", "xpaddingkey", "xpaddingheader",
			"xpaddingplacement", "xpaddingmethod", "uplinkhttpmethod", "sessionidplacement", "sessionidkey", "sessionidtable",
			"seqplacement", "seqkey", "uplinkdataplacement", "uplinkdatakey", "uplinkchunksize", "nogrpcheader",
			"scmaxeachpostbytes", "scminpostsintervalms", "nosseheader", "scmaxbufferedposts", "scstreamupserversecs", "servermaxheaderbytes":
			// Native client settings and recognized server-only fields in shared templates.
		case "sessionidlength":
			// Bound the upstream session-entropy calculation before building the profile.
			var length conf.Int32Range
			if json.Unmarshal(value, &length) != nil || length.From <= 0 || length.To > 256 {
				return unsupported("XHTTP session ID length")
			}
		case "xmux":
			if err := validateManagedRawSettings(value, map[string]bool{"maxconcurrency": true, "maxconnections": true,
				"cmaxreusetimes": true, "hmaxrequesttimes": true, "hmaxreusablesecs": true, "hkeepaliveperiod": true}, "XHTTP XMUX"); err != nil {
				return err
			}
		case "extra":
			if !outer {
				return unsupported("nested XHTTP extra")
			}
			if err := validateRawXHTTPSettings(value, false); err != nil {
				return err
			}
		default:
			return unsupported("XHTTP option")
		}
	}
	return nil
}

func validateManagedRawSettings(raw json.RawMessage, allowed map[string]bool, name string) error {
	if len(raw) == 0 || string(raw) == "null" {
		return configError(name + " settings missing")
	}
	var settings map[string]json.RawMessage
	if json.Unmarshal(raw, &settings) != nil {
		return configError(name + " settings")
	}
	seen := make(map[string]bool, len(settings))
	for key := range settings {
		key = strings.ToLower(key)
		if seen[key] {
			return configError("ambiguous " + name + " settings")
		}
		seen[key] = true
		if !allowed[key] {
			return unsupported(name + " option")
		}
	}
	return nil
}

func validateDNS(value json.RawMessage) error {
	var config struct {
		Servers []json.RawMessage
		Hosts   map[string]json.RawMessage
	}
	if len(value) != 0 && json.Unmarshal(value, &config) != nil {
		return configError("invalid DNS configuration")
	}
	if len(config.Servers) == 0 {
		return unsupported("explicit Xray DNS servers required")
	}
	for _, server := range config.Servers {
		var address string
		if json.Unmarshal(server, &address) != nil {
			var item struct{ Address string }
			if json.Unmarshal(server, &item) != nil {
				return configError("invalid DNS server")
			}
			address = item.Address
		}
		if literalDNSIP(address) || strings.EqualFold(address, "fakedns") {
			continue
		}
		if u, err := url.Parse(address); err == nil && u.User == nil && u.Hostname() != "" {
			switch u.Scheme {
			case "tcp", "https", "h2c": // These modes go through the Xray dispatcher.
				host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
				if literalDNSIP(host) || staticDNSIPs(config.Hosts[host]) {
					continue
				}
			}
		}
		return unsupported("DNS requires routed literal IPs, static bootstrap, or FakeDNS")
	}
	return nil
}

func staticDNSIPs(raw json.RawMessage) bool {
	var single string
	if json.Unmarshal(raw, &single) == nil {
		return literalDNSIP(single)
	}
	var ips []string
	if json.Unmarshal(raw, &ips) != nil || len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if !literalDNSIP(ip) {
			return false
		}
	}
	return true
}

func literalDNSIP(value string) bool {
	if len(value) > 2 && value[0] == '[' && value[len(value)-1] == ']' {
		value = value[1 : len(value)-1]
	}
	ip, err := netip.ParseAddr(value)
	return err == nil && ip.Zone() == "" && !ip.Is4In6()
}

func parseInbound(item rawInbound) (inbound, error) {
	if item.Tag == "" {
		return inbound{}, configError("TUN inbound tag missing")
	}
	var settings rawTunSettings
	if len(item.Settings) == 0 || json.Unmarshal(item.Settings, &settings) != nil {
		return inbound{}, configError("invalid TUN settings")
	}
	if len(settings.Gateway) == 0 {
		return inbound{}, configError("TUN gateway missing")
	}
	addresses := make([]netip.Addr, 0, len(settings.Gateway))
	for _, value := range settings.Gateway {
		address, err := netip.ParseAddr(value)
		if err != nil || !address.IsValid() || address.Is4In6() {
			return inbound{}, configError("invalid TUN gateway")
		}
		addresses = append(addresses, address)
	}
	result := inbound{tag: item.Tag, level: settings.UserLevel, addresses: addresses}
	if item.Sniffing == nil {
		return result, nil
	}
	if len(item.Sniffing.DomainsExcluded) != 0 || len(item.Sniffing.IPsExcluded) != 0 {
		return inbound{}, unsupported("TUN sniffing exclusions")
	}
	for _, protocol := range item.Sniffing.DestOverride {
		switch strings.ToLower(protocol) {
		case "http":
			result.sniffing.OverrideDestinationForProtocol = append(result.sniffing.OverrideDestinationForProtocol, "http")
		case "tls", "https", "ssl":
			result.sniffing.OverrideDestinationForProtocol = append(result.sniffing.OverrideDestinationForProtocol, "tls")
		case "quic":
			result.sniffing.OverrideDestinationForProtocol = append(result.sniffing.OverrideDestinationForProtocol, "quic")
		case "fakedns", "fakedns+others":
			result.sniffing.OverrideDestinationForProtocol = append(result.sniffing.OverrideDestinationForProtocol, "fakedns")
		default:
			return inbound{}, configError("unknown sniffing protocol")
		}
	}
	result.sniffing.Enabled = item.Sniffing.Enabled
	result.sniffing.MetadataOnly = item.Sniffing.MetadataOnly
	result.sniffing.RouteOnly = item.Sniffing.RouteOnly
	return result, nil
}

// Plan projects the standard mobile IPv4 interface. A packet-stack IPv6
// address does not enable an OS-level IPv6 default route.
func (p *Profile) Plan() engine.NetworkPlan {
	for _, address := range p.inbound.addresses {
		if address.Is4() {
			return engine.NetworkPlan{
				Addresses: []string{netip.PrefixFrom(address, 30).String()},
				Routes:    []string{"0.0.0.0/0"},
				DNS:       []string{"1.1.1.1"},
				MTU:       1500,
			}
		}
	}
	return engine.NetworkPlan{}
}

type packetContextConfig struct{}

func init() {
	common.Must(common.RegisterConfig(packetContextConfig{}, func(ctx context.Context, _ interface{}) (interface{}, error) {
		return ctx, nil
	}))
}

// Runtime is the one active instance for a prepared profile.
type Runtime struct {
	profile         *Profile
	instance        *core.Instance
	stack           tun.Stack
	port            engine.Port
	underlay        engine.Underlay
	inbound         inbound
	ctx             context.Context
	cancel          context.CancelFunc
	transports      *managedTransportRegistry
	trace           atomic.Pointer[flowtrace.Capture]
	traceIDs        atomic.Uint64
	tracedOutbounds sync.Map // *session.Outbound -> *flowtrace.Handle
	routeFlows      sync.Map // *session.Inbound -> observation at TUN acceptance
	routeMu         sync.Mutex
	autoRoute       *autoRouteObservation

	workers   sync.WaitGroup
	handlerMu sync.Mutex
	closed    atomic.Bool
	once      sync.Once
	err       error

	assetWasSet bool
	oldAsset    string
}

var (
	owner          atomic.Pointer[Runtime]
	controllerOnce sync.Once
	controllerErr  error
)

func installController() error {
	controllerOnce.Do(func() {
		controllerErr = internet.RegisterDialerController(func(_ string, _ string, conn syscall.RawConn) error {
			runtime := owner.Load()
			if runtime == nil || runtime.closed.Load() {
				return engine.ErrUnderlay
			}
			var protectErr error
			if err := conn.Control(func(fd uintptr) { protectErr = runtime.underlay.Protect(int(fd)) }); err != nil {
				return fmt.Errorf("%w: socket control", engine.ErrUnderlay)
			}
			if protectErr != nil {
				return fmt.Errorf("%w: protect", engine.ErrUnderlay)
			}
			return nil
		})
		if controllerErr == nil {
			internet.UseAlternativeSystemDialer(&underlayDialer{})
		}
	})
	if controllerErr != nil {
		return fmt.Errorf("%w: socket controller", engine.ErrUnderlay)
	}
	return nil
}

type underlayDialer struct{ internet.DefaultSystemDialer }

func (d underlayDialer) Dial(ctx context.Context, src xnet.Address, dest xnet.Destination, opts *internet.SocketConfig) (xnet.Conn, error) {
	r := runtimeFromContext(ctx)
	if r == nil {
		return nil, engine.ErrUnderlay
	}
	if !dest.Address.Family().IsDomain() {
		return d.DefaultSystemDialer.Dial(ctx, src, dest, opts)
	}
	host := dest.Address.Domain()
	var addresses []xnet.Address
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) > 0 && outbounds[len(outbounds)-1].Name == "freedom" {
		// A direct outbound can reach this dialer with a sniffed user hostname.
		// It is not a gateway and must not be sent to the physical resolver.
		ips, err := internet.LookupForIP(host, internet.DomainStrategy_FORCE_IP, src)
		if err != nil {
			return nil, err
		}
		for _, ip := range ips {
			addresses = append(addresses, xnet.IPAddress(ip))
		}
	} else {
		ips, err := r.underlay.Resolve(ctx, host)
		if err != nil || len(ips) == 0 {
			return nil, engine.ErrUnderlay
		}
		for _, ip := range ips {
			addresses = append(addresses, xnet.IPAddress(ip.AsSlice()))
		}
	}
	var err error = engine.ErrUnderlay
	for _, address := range addresses {
		if r.ctx.Err() != nil || ctx.Err() != nil {
			return nil, engine.ErrUnderlay
		}
		dest.Address = address
		c, e := d.DefaultSystemDialer.Dial(ctx, src, dest, opts)
		if e == nil {
			return c, nil
		}
		err = e
	}
	return nil, err
}

// StartFlowTrace enables one bounded, local flow capture for this runtime.
func (r *Runtime) StartFlowTrace(limit int, resolve flowtrace.OwnerResolver) (*flowtrace.Capture, error) {
	if limit < 1 {
		return nil, configError("flow trace capacity")
	}
	for {
		if r.closed.Load() {
			return nil, engine.ErrStopped
		}
		current := r.trace.Load()
		if current != nil {
			if current.Active() {
				return nil, engine.ErrBusy
			}
			r.trace.CompareAndSwap(current, nil)
			continue
		}
		capture := flowtrace.NewWithIDs(limit, &r.traceIDs, resolve)
		if !r.trace.CompareAndSwap(nil, capture) {
			continue
		}
		if r.closed.Load() {
			r.trace.CompareAndSwap(capture, nil)
			capture.Close()
			return nil, engine.ErrStopped
		}
		return capture, nil
	}
}

// Start creates Xray and attaches its public packet stack to the supplied port.
func (p *Profile) Start(ctx context.Context, port engine.Port, underlay engine.Underlay, mtu int) (*Runtime, error) {
	if port == nil || underlay == nil || mtu <= 0 || mtu > 65535 {
		return nil, fmt.Errorf("%w: port, underlay, and MTU are required", engine.ErrStart)
	}
	if err := ctx.Err(); err != nil {
		return nil, contextError(err)
	}
	if err := installController(); err != nil {
		return nil, err
	}

	runtimeCtx, cancel := context.WithCancel(ctx)
	runtime := &Runtime{profile: p, port: port, underlay: underlay, inbound: p.inbound, cancel: cancel}
	runtime.ctx = context.WithValue(runtimeCtx, runtimeContextKey{}, runtime)
	runtime.transports = newManagedTransportRegistry(runtime)
	if !owner.CompareAndSwap(nil, runtime) {
		cancel()
		return nil, engine.ErrBusy
	}
	if err := runtime.setAssets(p.assets); err != nil {
		return runtime.startFailure(err)
	}

	config, err := core.LoadConfig("json", bytes.NewReader(p.raw))
	if err != nil {
		return runtime.startFailure(configError("Xray configuration"))
	}
	if err := configureLogging(config); err != nil {
		return runtime.startFailure(err)
	}
	configureRouteObservation(config)
	if err := prepareManagedTransports(config, true); err != nil {
		return runtime.startFailure(err)
	}
	runtime.instance, err = core.NewWithContext(runtime.ctx, config)
	if err != nil {
		return runtime.startFailure(fmt.Errorf("%w: Xray initialization", engine.ErrStart))
	}
	if err := guardLoopbacks(runtime.ctx, runtime.instance, config); err != nil {
		return runtime.startFailure(err)
	}
	resolver, ok := runtime.instance.GetFeature(dns.ClientType()).(interface{ MayUseSystemResolver() bool })
	if !ok || resolver.MayUseSystemResolver() {
		return runtime.startFailure(unsupported("Xray DNS can use the system resolver"))
	}
	if err := runtime.instance.Start(); err != nil {
		return runtime.startFailure(fmt.Errorf("%w: Xray start", engine.ErrStart))
	}
	// Like a native inbound, the packet handler needs the instance context for sniffing.
	packetContext, err := core.CreateObject(runtime.instance, packetContextConfig{})
	if err != nil {
		return runtime.startFailure(engine.ErrStart)
	}
	stack, err := tun.NewStack(runtimeCtx, tun.StackOptions{
		Tun:       &packetPort{port: port},
		MTU:       uint32(mtu),
		Addresses: p.inbound.addresses,
		Remote:    true,
	}, &packetHandler{runtime: runtime, ctx: packetContext.(context.Context)})
	runtime.stack = stack
	if err == nil {
		err = stack.Start()
	}
	if err != nil {
		return runtime.startFailure(fmt.Errorf("%w: packet stack", engine.ErrStart))
	}
	return runtime, nil
}

func (r *Runtime) startFailure(cause error) (*Runtime, error) {
	if err := r.Close(); err != nil {
		return r, errors.Join(engine.ErrUnconfirmed, cause)
	}
	return nil, cause
}

func (r *Runtime) setAssets(path string) error {
	if path == "" {
		return nil
	}
	r.oldAsset, r.assetWasSet = os.LookupEnv("XRAY_LOCATION_ASSET")
	if err := os.Setenv("XRAY_LOCATION_ASSET", path); err != nil {
		return fmt.Errorf("%w: asset directory", engine.ErrStart)
	}
	return nil
}

func (r *Runtime) restoreAssets() {
	if r.assetWasSet {
		_ = os.Setenv("XRAY_LOCATION_ASSET", r.oldAsset)
	} else if r.oldAsset != "" || r.profile.assets != "" {
		_ = os.Unsetenv("XRAY_LOCATION_ASSET")
	}
}

func (r *Runtime) Close() error {
	r.once.Do(func() {
		r.closed.Store(true)
		r.routeMu.Lock()
		r.autoRoute = nil
		r.routeMu.Unlock()
		if trace := r.trace.Swap(nil); trace != nil {
			trace.Close()
		}
		r.cancel()
		r.handlerMu.Lock()
		r.handlerMu.Unlock()
		var errs []error
		if r.transports != nil {
			errs = append(errs, r.transports.Close())
		}
		if r.stack != nil {
			errs = append(errs, r.stack.Close())
		}
		if r.instance != nil {
			errs = append(errs, r.instance.Close())
		}
		errs = append(errs, r.port.Close())
		r.workers.Wait()
		r.restoreAssets()
		if err := errors.Join(errs...); err != nil {
			r.err = fmt.Errorf("%w: %v", engine.ErrUnconfirmed, err)
			return
		}
		owner.CompareAndSwap(r, nil)

	})
	return r.err
}

// Candidates returns the stable candidate set selected by Xray for a balancer.
func (r *Runtime) Candidates(balancer string) ([]string, error) {
	if r.closed.Load() {
		return nil, engine.ErrStopped
	}
	selector, ok := r.instance.GetFeature(outbound.ManagerType()).(outbound.HandlerSelector)
	filters := r.profile.balancers[balancer]
	if !ok || len(filters) == 0 {
		return nil, engine.ErrNoCandidate
	}
	candidates := selector.Select(filters)
	if len(candidates) == 0 {
		return nil, fmt.Errorf("%w: balancer", engine.ErrNoCandidate)
	}
	candidates = slices.Clone(candidates)
	slices.Sort(candidates)
	return slices.Compact(candidates), nil
}

// ManagedCandidates gates AUTO on a single effective TUN/TCP balancer and
// proxy-only members. Manual measurement does not depend on this route gate.
func (r *Runtime) ManagedCandidates(balancer string) ([]string, error) {
	if balancer == "" || r.profile.managed != balancer {
		return nil, engine.ErrUnsupported
	}
	tags, err := r.Candidates(balancer)
	if err != nil {
		return nil, err
	}
	for _, tag := range tags {
		switch r.profile.protocols[tag] {
		case "vless", "vmess", "trojan", "shadowsocks", "socks", "http":
		default:
			return nil, engine.ErrUnsupported
		}
		for group, filters := range r.profile.balancers {
			if group != balancer && slices.ContainsFunc(filters, func(prefix string) bool { return strings.HasPrefix(tag, prefix) }) {
				return nil, engine.ErrUnsupported
			}
		}
	}
	slices.SortFunc(tags, func(a, b string) int { return cmp.Compare(r.profile.order[a], r.profile.order[b]) })
	return tags, nil
}

// ManagedCandidatesFor checks the effective TCP route for this AUTO target with
// the running Xray router; conditional direct and block rules remain in force.
func (r *Runtime) ManagedCandidatesFor(balancer, rawURL string) ([]string, error) {
	tags, err := r.ManagedCandidates(balancer)
	if err != nil {
		return nil, err
	}
	target, err := url.Parse(rawURL)
	if err != nil || target.Scheme != "https" || target.Hostname() == "" {
		return nil, engine.ErrUnsupported
	}
	if r.profile.uncertainIP {
		if _, err := netip.ParseAddr(target.Hostname()); err != nil {
			return nil, engine.ErrUnsupported
		}
	}
	port := 443
	if target.Port() != "" {
		port, err = strconv.Atoi(target.Port())
		if err != nil || port < 1 || port > 65535 {
			return nil, engine.ErrUnsupported
		}
	}
	router, ok := r.instance.GetFeature(routing.RouterType()).(routing.Router)
	if !ok {
		return nil, engine.ErrUnsupported
	}
	route, err := router.PickRoute(&routingsession.Context{
		Inbound:  &session.Inbound{Tag: r.inbound.tag},
		Outbound: &session.Outbound{Target: xnet.TCPDestination(xnet.ParseAddress(target.Hostname()), xnet.Port(port))},
	})
	if err != nil || (!slices.Contains(tags, route.GetOutboundTag()) && route.GetOutboundTag() != r.profile.managedFallback) {
		return nil, engine.ErrUnsupported
	}
	return tags, nil
}

// Override pins a balancer to a verified outbound. An empty tag restores its profile strategy.
func (r *Runtime) Override(balancer, tag string) error {
	r.routeMu.Lock()
	defer r.routeMu.Unlock()
	if r.closed.Load() {
		return engine.ErrStopped
	}
	if tag != "" && r.autoRoute != nil && r.autoRoute.balancer == balancer && !r.autoRoute.allowed {
		return engine.ErrUnsupported
	}
	candidates, err := r.Candidates(balancer)
	if err != nil {
		return err
	}
	if tag != "" && !slices.Contains(candidates, tag) && (r.profile.fallbacks[balancer] != tag || r.hasOutbound(tag) != nil) {
		return fmt.Errorf("%w: outbound is not a candidate", engine.ErrNoCandidate)
	}
	router, ok := r.instance.GetFeature(routing.RouterType()).(routing.BalancerOverrider)
	if !ok || router.SetOverrideTarget(balancer, tag) != nil {
		return fmt.Errorf("%w: balancer", engine.ErrNoCandidate)
	}
	return nil
}

// Probe performs one HTTPS request through exactly the supplied outbound tag.
func (r *Runtime) Probe(ctx context.Context, tag, rawURL string, status int) (time.Duration, error) {
	if r.closed.Load() {
		return 0, engine.ErrStopped
	}
	if err := r.hasOutbound(tag); err != nil {
		return 0, err
	}
	return r.probe(ctx, tag, rawURL, status)
}

func (r *Runtime) probe(ctx context.Context, tag, rawURL string, status int) (time.Duration, error) {
	target, err := url.Parse(rawURL)
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil || target.Fragment != "" {
		return 0, configError("probe URL")
	}
	if status < 100 || status > 599 {
		return 0, configError("probe status")
	}
	if err := ctx.Err(); err != nil {
		return 0, contextError(err)
	}
	port := 443
	if target.Port() != "" {
		port, err = strconv.Atoi(target.Port())
		if err != nil || port < 1 || port > 65535 {
			return 0, configError("probe port")
		}
	}
	host := target.Hostname()
	destination := xnet.TCPDestination(xnet.ParseAddress(host), xnet.Port(port))

	started := time.Now()
	dialCtx, stop := r.requestContext(ctx)
	defer stop()
	if tag != "" {
		dialCtx = session.SetForcedOutboundTagToContext(dialCtx, tag)
	} else {
		dialCtx = session.ContextWithInbound(dialCtx, &session.Inbound{
			Name: "tun", Tag: r.inbound.tag, User: &protocol.MemoryUser{Level: r.inbound.level},
		})
		dialCtx = session.ContextWithContent(dialCtx, &session.Content{SniffingRequest: r.inbound.sniffing})
	}
	connection, err := core.Dial(dialCtx, r.instance, destination)
	if err != nil {
		return 0, contextOrProbeError(dialCtx)
	}
	if err := probeHTTPS(dialCtx, connection, target, status); err != nil {
		return 0, err
	}
	return time.Since(started), nil
}

func probeHTTPS(ctx context.Context, connection xnet.Conn, target *url.URL, status int) error {
	// core.Dial returns a connection with no-op deadlines. Closing it
	// interrupts both read and write, including a stalled TLS handshake.
	var closeOnce sync.Once
	closeConn := func() { closeOnce.Do(func() { _ = connection.Close() }) }
	stop := context.AfterFunc(ctx, closeConn)
	defer stop()
	defer closeConn()
	if err := ctx.Err(); err != nil {
		return contextError(err)
	}

	tlsConnection := tls.Client(connection, &tls.Config{ServerName: target.Hostname(), MinVersion: tls.VersionTLS12})
	if err := tlsConnection.HandshakeContext(ctx); err != nil {
		return contextOrProbeError(ctx)
	}
	request := &http.Request{Method: http.MethodGet, URL: target, Host: target.Host, Close: true}
	if err := request.Write(tlsConnection); err != nil {
		return contextOrProbeError(ctx)
	}
	response, err := http.ReadResponse(bufio.NewReader(io.LimitReader(tlsConnection, 64<<10)), request)
	if err != nil {
		return contextOrProbeError(ctx)
	}
	closeConn()
	_ = response.Body.Close()
	if ctx.Err() != nil {
		return contextOrProbeError(ctx)
	}
	if response.StatusCode != status || response.StatusCode/100 == 3 {
		return engine.ErrProbe
	}
	return nil
}

func (r *Runtime) hasOutbound(tag string) error {
	if tag == "" {
		return fmt.Errorf("%w: outbound tag", engine.ErrNoCandidate)
	}
	manager, ok := r.instance.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if !ok || manager.GetHandler(tag) == nil {
		return fmt.Errorf("%w: outbound tag", engine.ErrNoCandidate)
	}
	return nil
}

type packetPort struct{ port engine.Port }

func (*packetPort) Start() error          { return nil }
func (p *packetPort) Close() error        { return p.port.Close() }
func (*packetPort) Name() (string, error) { return "", engine.ErrUnsupported }
func (*packetPort) Index() (int, error)   { return 0, engine.ErrUnsupported }
func (p *packetPort) ReadPacket(buffer []byte) ([]byte, error) {
	n, err := p.port.ReadPacket(buffer)
	return buffer[:n], err
}
func (p *packetPort) WritePacket(header, payload []byte) error {
	packet := append(append(make([]byte, 0, len(header)+len(payload)), header...), payload...)
	return p.port.WritePacket(packet)
}

type packetHandler struct {
	runtime *Runtime
	ctx     context.Context
}

type tracedReader struct {
	buf.Reader
	flow *flowtrace.Handle
}

func (r tracedReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	content, err := r.Reader.ReadMultiBuffer()
	r.flow.AddUplink(int64(content.Len()))
	observeTraceDNS(r.flow, content, true)
	return content, err
}

type tracedWriter struct {
	buf.Writer
	flow *flowtrace.Handle
}

func (w tracedWriter) Close() error { return common.Close(w.Writer) }
func (w tracedWriter) Interrupt()   { _ = common.Interrupt(w.Writer) }

func (w tracedWriter) WriteMultiBuffer(content buf.MultiBuffer) error {
	n := int64(content.Len())
	var parts [][]byte
	var dropped bool
	if w.flow.DNSActive() {
		parts, dropped = copyTraceDNS(content)
		defer zeroTraceDNS(parts)
	}
	if err := w.Writer.WriteMultiBuffer(content); err != nil {
		return err
	}
	w.flow.AddDownlink(n)
	for _, part := range parts {
		w.flow.ObserveDNS(part, false)
	}
	if dropped {
		w.flow.DropDNS()
	}
	return nil
}

func (h *packetHandler) HandleConnection(connection xnet.Conn, destination xnet.Destination) {
	h.runtime.handlerMu.Lock()
	if h.runtime.closed.Load() {
		h.runtime.handlerMu.Unlock()
		_ = connection.Close()
		return
	}
	h.runtime.workers.Add(1)
	h.runtime.handlerMu.Unlock()
	defer h.runtime.workers.Done()
	defer connection.Close()

	source := xnet.DestinationFromAddr(connection.RemoteAddr())
	tunInbound := &session.Inbound{
		Name:          "tun",
		Tag:           h.runtime.inbound.tag,
		CanSpliceCopy: 3,
		Source:        source,
		User:          &protocol.MemoryUser{Level: h.runtime.inbound.level},
	}
	h.runtime.routeMu.Lock()
	if h.runtime.autoRoute != nil {
		h.runtime.routeFlows.Store(tunInbound, h.runtime.autoRoute)
		defer h.runtime.routeFlows.Delete(tunInbound)
	}
	h.runtime.routeMu.Unlock()
	ctx := session.ContextWithInbound(h.ctx, tunInbound)
	ctx = session.ContextWithContent(ctx, &session.Content{SniffingRequest: h.runtime.inbound.sniffing})
	ctx = session.SubContextFromMuxInbound(ctx)
	if diagnostics.FromContext(ctx).Enabled("debug") {
		ctx = clog.ContextWithAccessMessage(ctx, &clog.AccessMessage{
			From: connection.RemoteAddr(), To: destination, Status: clog.AccessAccepted,
		})
	}

	if capture := h.runtime.trace.Load(); capture != nil && capture.Active() {
		flowCtx, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(flowCtx, func() { _ = connection.Close() })
		started := time.Now()
		var owner *int
		if resolve := capture.ResolveOwner; resolve != nil && source.Address != nil && destination.Address != nil &&
			source.Address.Family().IsIP() && destination.Address.Family().IsIP() && source.Network == destination.Network && traceNetwork(destination) {
			uid := resolve(destination.Network.SystemString(), source.Address.IP(), int(source.Port), destination.Address.IP(), int(destination.Port))
			if uid >= 0 {
				owner = &uid
			}
		}
		flow := capture.Open(flowtrace.Open{
			Network:             destination.Network.SystemString(),
			Source:              source.NetAddr(),
			OwnerUID:            owner,
			StartedAt:           started,
			OriginalDestination: destination.String(),
			DNS:                 traceDNSDestination(destination),
		}, cancel)
		if flow != nil {
			defer stop()
			defer cancel()
			outbound := &session.Outbound{}
			defer bindTraceOutbound(h.runtime, outbound, flow)()
			flowCtx = session.ContextWithOutbounds(flowCtx, []*session.Outbound{outbound})
			flowCtx = session.TrackedConnectionError(flowCtx, traceErrorObserver{flow: flow})
			link := &transport.Link{
				Reader: tracedReader{Reader: buf.NewReader(connection), flow: flow},
				Writer: tracedWriter{Writer: buf.NewWriter(connection), flow: flow},
			}
			err := h.runtime.instance.GetFeature(routing.DispatcherType()).(routing.Dispatcher).DispatchLink(flowCtx, destination, link)
			recordTraceFailure(flow, flowtrace.FailureDispatch, err)
			target, routeTarget := "", ""
			if outbound.Target.IsValid() {
				target = outbound.Target.String()
			}
			if outbound.RouteTarget.IsValid() {
				routeTarget = outbound.RouteTarget.String()
			}
			flow.Route(outbound.Tag, target, routeTarget)
			flow.Finish()
			return
		}
		stop()
		cancel()
	}

	link := &transport.Link{Reader: buf.NewReader(connection), Writer: buf.NewWriter(connection)}
	_ = h.runtime.instance.GetFeature(routing.DispatcherType()).(routing.Dispatcher).DispatchLink(ctx, destination, link)
}

func configError(detail string) error { return fmt.Errorf("%w: %s", engine.ErrConfig, detail) }
func unsupported(detail string) error { return fmt.Errorf("%w: %s", engine.ErrUnsupported, detail) }

func contextError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return engine.ErrTimeout
	}
	return engine.ErrCancelled
}

func contextOrProbeError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return contextError(err)
	}
	return engine.ErrProbe
}

var _ engine.Runtime = (*Runtime)(nil)
var _ tun.Tun = (*packetPort)(nil)
var _ tun.ConnectionHandler = (*packetHandler)(nil)
var _ io.Closer = (*Runtime)(nil)
