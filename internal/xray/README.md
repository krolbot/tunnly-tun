# Xray adapter

`Prepare` accepts native Xray JSON with exactly one `protocol: "tun"` inbound. The adapter removes that inbound, retains its tag, user level, gateway addresses, and supported sniffing metadata, then attaches the host's `engine.Port` through Xray's public `tun.NewStack` API.

## Supported matrix

| Area | Supported |
| --- | --- |
| TUN inbound | One tagged inbound; literal IPv4/IPv6 `settings.gateway`; host owns the system TUN |
| Outbounds | `freedom`, `blackhole`, `dns`, `vless`, `vmess`, `trojan`, `shadowsocks`, `socks`, `http` |
| Transport validation | `raw`/`tcp`, `ws`, `grpc`, and `httpupgrade`; explicit source address, interface and routing-mark overrides are rejected |
| Routing | Xray routing rules, tagged direct outbounds, one balancer candidate set and override |
| DNS | Xray DNS policy for user traffic; DNS upstreams must use literal IP addresses |
| Sniffing | `enabled`, `destOverride`, `metadataOnly`, `routeOnly`; exclusion lists are rejected |
| Probe | One TLS-verified HTTPS GET through an exact existing outbound tag; expected status only, redirects fail |
| IP | IPv4 and IPv6 packet gateway addresses; IPv4-mapped IPv6 is rejected |

The adapter installs one process-wide Xray socket controller while a runtime owns it. Every socket is passed to `engine.Underlay.Protect` before use; a missing port, underlay, or MTU fails startup. The system dialer resolves a domain on the current host underlay before dialing a literal IP; the original Xray config and TLS identity are unchanged. Xray DNS policy for tunnel traffic is distinct from this underlay resolver. Allowlisted remote transports still require validation on both mobile platforms.

`Profile.Plan()` is deliberately empty because Xray has no system interface addresses, routes, DNS, or MTU for the host to apply.

## Lifecycle

`Runtime.Close` closes the public packet stack, Xray instance, and attempt-owned port, waits for in-flight packet handlers, and restores the preceding Xray asset environment. A close error is returned as `engine.ErrUnconfirmed`; the process-wide owner is released only after this cleanup attempt.
