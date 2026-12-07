# Xray adapter

`Prepare` accepts native Xray JSON with exactly one `protocol: "tun"` inbound. The adapter removes that inbound, retains its tag, user level, gateway addresses, and supported sniffing metadata, then attaches the host's `engine.Port` through Xray's public `tun.NewStack` API.

## Supported matrix

| Area | Supported |
| --- | --- |
| TUN inbound | One tagged inbound; literal IPv4/IPv6 `settings.gateway`; host owns the system TUN |
| Outbounds | `freedom`, `blackhole`, `dns`, `vless`, `vmess`, `trojan`, `shadowsocks`, `socks`, `http` |
| Transport validation | `raw`/`tcp`, `ws`/`websocket`, and `httpupgrade`; explicit source address, interface and routing-mark overrides are rejected |
| Routing | Xray routing rules or a host-provided `.lua` routing script; tagged direct outbounds and one balancer candidate set referenced by a matching routing rule |
| DNS | Non-empty `dns.servers`: literal IPs for UDP; `tcp`, `https`, or `h2c` URLs with literal IP hosts; `fakedns` when configured. Xray retains its DNS routing rules. |
| Sniffing | `enabled`, `destOverride`, `metadataOnly`, `routeOnly`; exclusion lists are rejected |
| Probe | One TLS-verified HTTPS GET through an exact existing outbound tag; expected status only, redirects fail |
| IP | IPv4 and IPv6 packet gateway addresses; IPv4-mapped IPv6 is rejected |

The adapter passes supported outbound sockets to `engine.Underlay.Protect` before use; a missing port, underlay, or MTU fails startup. The system dialer resolves a domain on the current host underlay before dialing a literal IP; the original Xray config and TLS identity are unchanged. Xray DNS policy for tunnel traffic is distinct from this underlay resolver. For example, `"dns": {"servers": ["1.1.1.1"]}` selects a routed UDP resolver. Omitted or empty `dns.servers`, `localhost`, and `+local` DNS modes are rejected rather than falling back to the process resolver. So are `sockopt.addressPortStrategy` and `freedom.finalRules`, which can call that resolver independently.

Proxy outbounds require the default or `AsIs` `sockopt.domainStrategy`: a pre-resolution strategy would look up the proxy gateway through Xray DNS instead of the host underlay. A hostname reaching the system dialer from `freedom` goes through Xray DNS, not the physical gateway resolver; if Xray DNS fails, the dial fails. gRPC is not supported by this adapter: the pinned Xray release retains a process-wide client after a stream closes. Global `env`/`transport` overrides and transport masks are also not supported. These restrictions apply at preparation, before a session opens a socket.

`Profile.Plan()` is deliberately empty because Xray has no system interface addresses, routes, DNS, or MTU for the host to apply.

## Lifecycle

`Runtime.Close` closes the public packet stack, Xray instance, and attempt-owned port, waits for in-flight packet handlers, and restores the preceding Xray asset environment. A close error is returned as `engine.ErrUnconfirmed`; the process-wide owner is released only after this cleanup attempt.
