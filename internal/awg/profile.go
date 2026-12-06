// SPDX-License-Identifier: Apache-2.0
package awg

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/krolbot/tunnly-tun/internal/engine"
)

type Profile struct {
	addresses []string
	dns       []string
	routes    []string
	mtu       int
	device    []string
	peers     []peer
}

type peer struct {
	publicKey string
	fields    []uapiField
	endpoint  string
	allowed   []string
}

type uapiField struct{ key, value string }

// Prepare parses an AmneziaWG quick-config 3.1 profile without retaining raw keys.
func Prepare(raw string) (*Profile, error) {
	p := &Profile{}
	var current *peer
	section := ""
	seen := map[string]bool{}

	for lineNo, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			switch strings.ToLower(strings.TrimSpace(line[1 : len(line)-1])) {
			case "interface":
				if section != "" {
					return nil, configError(lineNo, "duplicate Interface")
				}
				section, seen = "interface", map[string]bool{}
			case "peer":
				if section == "" {
					return nil, configError(lineNo, "Peer before Interface")
				}
				p.peers = append(p.peers, peer{})
				current, section, seen = &p.peers[len(p.peers)-1], "peer", map[string]bool{}
			default:
				return nil, configError(lineNo, "unknown section")
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || section == "" {
			return nil, configError(lineNo, "expected field")
		}
		key, value = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(value)
		if value == "" {
			return nil, configError(lineNo, "empty value")
		}
		if err := p.addField(section, current, seen, key, value); err != nil {
			return nil, fmt.Errorf("%w: line %d", engine.ErrConfig, lineNo+1)
		}
	}
	if section == "" || !seenInterface(p.device) || len(p.peers) == 0 {
		return nil, engine.ErrConfig
	}
	for _, peer := range p.peers {
		if peer.publicKey == "" || peer.endpoint == "" || len(peer.allowed) == 0 {
			return nil, engine.ErrConfig
		}
	}
	return p, nil
}

func configError(line int, reason string) error {
	return fmt.Errorf("%w: line %d: %s", engine.ErrConfig, line+1, reason)
}

func seenInterface(fields []string) bool {
	for _, field := range fields {
		if strings.HasPrefix(field, "private_key=") {
			return true
		}
	}
	return false
}

func (p *Profile) addField(section string, peer *peer, seen map[string]bool, key, value string) error {
	multi := key == "address" || key == "dns" || key == "allowedips"
	if seen[key] && !multi {
		return errors.New("duplicate field")
	}
	seen[key] = true
	if section == "interface" {
		switch key {
		case "privatekey":
			key, err := keyHex(value)
			if err != nil {
				return err
			}
			p.device = append(p.device, "private_key="+key)
		case "address":
			for _, item := range commaList(value) {
				prefix, err := netip.ParsePrefix(item)
				if err != nil {
					return err
				}
				p.addresses = append(p.addresses, prefix.String())
			}
		case "dns":
			for _, item := range commaList(value) {
				addr, err := netip.ParseAddr(item)
				if err != nil {
					return err
				}
				p.dns = append(p.dns, addr.String())
			}
		case "mtu":
			mtu, err := uintValue(value, 32)
			if err != nil || mtu == 0 {
				return errors.New("invalid mtu")
			}
			p.mtu = int(mtu)
		case "listenport":
			if _, err := uintValue(value, 16); err != nil {
				return err
			}
			p.device = append(p.device, "listen_port="+value)
		case "jc", "jmin", "jmax":
			if _, err := uintValue(value, 32); err != nil {
				return err
			}
			p.device = append(p.device, key+"="+value)
		case "s1", "s2", "s3", "s4":
			if _, err := uintValue(value, 16); err != nil {
				return err
			}
			p.device = append(p.device, key+"="+value)
		case "h1", "h2", "h3", "h4", "contentpaddingaddition", "rekeyaftertime", "rekeytimeout", "rejectaftertime", "keepalivetimeout", "maxhandshakeattempts":
			if err := rangeValue(value); err != nil {
				return err
			}
			p.device = append(p.device, uapiName(key)+"="+value)
		case "i1", "i2", "i3", "i4", "i5":
			p.device = append(p.device, key+"="+value)
		case "headerprotectionkey":
			if _, err := hex.DecodeString(value); err != nil || len(value) != 64 {
				return errors.New("invalid header key")
			}
			p.device = append(p.device, "header_protection_key="+value)
		case "randomtrailers", "disablecookies":
			if _, err := strconv.ParseBool(value); err != nil {
				return err
			}
			p.device = append(p.device, uapiName(key)+"="+value)
		default:
			return errors.New("unknown interface field")
		}
		return nil
	}

	switch key {
	case "publickey":
		k, err := keyHex(value)
		if err != nil {
			return err
		}
		peer.publicKey = k
	case "presharedkey":
		k, err := keyHex(value)
		if err != nil {
			return err
		}
		peer.fields = append(peer.fields, uapiField{"preshared_key", k})
	case "endpoint":
		if err := endpointValue(value); err != nil {
			return err
		}
		peer.endpoint = value
	case "allowedips":
		for _, item := range commaList(value) {
			prefix, err := netip.ParsePrefix(item)
			if err != nil {
				return err
			}
			item = prefix.String()
			peer.allowed = append(peer.allowed, item)
			p.routes = append(p.routes, item)
		}
	case "persistentkeepalive":
		if _, err := uintValue(value, 16); err != nil {
			return err
		}
		peer.fields = append(peer.fields, uapiField{"persistent_keepalive_interval", value})
	default:
		return errors.New("unknown peer field")
	}
	return nil
}

func commaList(value string) []string {
	items := strings.Split(value, ",")
	for i := range items {
		items[i] = strings.TrimSpace(items[i])
	}
	return items
}

func keyHex(value string) (string, error) {
	key, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(key) != 32 {
		return "", errors.New("invalid key")
	}
	return hex.EncodeToString(key), nil
}

func uintValue(value string, bits int) (uint64, error) { return strconv.ParseUint(value, 10, bits) }

func rangeValue(value string) error {
	parts := strings.Split(value, "-")
	if len(parts) < 1 || len(parts) > 2 {
		return errors.New("invalid range")
	}
	lo, err := uintValue(parts[0], 32)
	if err != nil {
		return err
	}
	if len(parts) == 2 {
		hi, err := uintValue(parts[1], 32)
		if err != nil || hi < lo {
			return errors.New("invalid range")
		}
	}
	return nil
}

func endpointValue(value string) error {
	host, port, err := net.SplitHostPort(value)
	if err != nil || host == "" {
		return errors.New("invalid endpoint")
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return errors.New("invalid endpoint")
	}
	return nil
}

func uapiName(key string) string {
	switch key {
	case "contentpaddingaddition":
		return "content_padding_addition"
	case "rekeyaftertime":
		return "rekey_after_time"
	case "rekeytimeout":
		return "rekey_timeout"
	case "rejectaftertime":
		return "reject_after_time"
	case "keepalivetimeout":
		return "keepalive_timeout"
	case "maxhandshakeattempts":
		return "max_handshake_attempts"
	case "randomtrailers":
		return "random_trailers"
	case "disablecookies":
		return "disable_cookies"
	}
	return key
}

func (p *Profile) Plan() engine.NetworkPlan {
	return engine.NetworkPlan{Addresses: append([]string(nil), p.addresses...), Routes: append([]string(nil), p.routes...), DNS: append([]string(nil), p.dns...), MTU: p.mtu}
}
