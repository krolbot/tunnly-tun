# Xray adapter

`Prepare` accepts native Xray JSON with exactly one `protocol: "tun"` inbound. The adapter removes that inbound, retains its tag, user level, gateway addresses, and supported sniffing metadata, then attaches the host's `engine.Port` through Xray's public `tun.NewStack` API.

## Supported matrix

| Area | Supported |
| --- | --- |
| TUN inbound | One tagged inbound; literal IPv4/IPv6 `settings.gateway`; host owns the system TUN |
| Outbounds | `freedom`, `blackhole`, `dns`, `vless`, `vmess`, `trojan`, `shadowsocks`, `socks`, `http` |
| Transport validation | `raw`/`tcp`, `ws`/`websocket`, `httpupgrade`, `xhttp`/`splithttp`, and `grpc`; explicit source address, interface and routing-mark overrides are rejected |
| Routing | Xray routing rules or a host-provided `.lua` routing script; tagged direct outbounds and one balancer candidate set referenced by a matching routing rule |
| DNS | Non-empty `dns.servers`: literal IPs for UDP; `tcp`, `https`, or `h2c` URLs with literal IP hosts or an exact hostname-to-literal-IP mapping in `dns.hosts`; `fakedns` when configured. Xray retains the DNS hostname, TLS identity, and routing rules. |
| Sniffing | `enabled`, `destOverride`, `metadataOnly`, `routeOnly`; exclusion lists are rejected |
| Probe | One TLS-verified HTTPS GET through an exact existing outbound tag; expected status only, redirects fail |
| IP | IPv4 and IPv6 packet gateway addresses; IPv4-mapped IPv6 is rejected |

The adapter passes supported outbound sockets to `engine.Underlay.Protect` before use; a missing port, underlay, or MTU fails startup. The system dialer resolves a domain on the current host underlay before dialing a literal IP; the original Xray config and TLS identity are unchanged. Xray DNS policy for tunnel traffic is distinct from this underlay resolver. For example, `"dns": {"servers": ["1.1.1.1"]}` selects a routed UDP resolver. Omitted or empty `dns.servers`, `localhost`, and `+local` DNS modes are rejected rather than falling back to the process resolver. So are `sockopt.addressPortStrategy` and `freedom.finalRules`, which can call that resolver independently.

Proxy outbounds require the default or `AsIs` `sockopt.domainStrategy`: a pre-resolution strategy would look up the proxy gateway through Xray DNS instead of the host underlay. A hostname reaching the system dialer from `freedom` goes through Xray DNS, not the physical gateway resolver; if Xray DNS fails, the dial fails. Global `env`/`transport` overrides and transport masks are not supported.

### XHTTP and gRPC

Use native `streamSettings` with `security: "tls"`. The peer must negotiate `h2`, with no HTTP/1.1 or QUIC fallback.

- **XHTTP:** `network: "xhttp"` (alias `splithttp`), with `host`, `path`, `headers`, and `mode` in `xhttpSettings` (alias `splithttpSettings`). Supported modes are `auto` (selects `packet-up`), `packet-up`, `stream-up`, and `stream-one`. The adapter accepts Xray's request padding (up to 64 KiB), HTTP method, session and sequence placement, session ID generation (up to 256 bytes), upload data placement, and `noGRPCHeader`. `extra` follows Xray precedence (its fields replace outer settings except `host`, `path`, and `mode`). Packet uploads honor the configured size range (up to 16 MiB) and minimum interval. Shared templates may include the recognized server-only `noSSEHeader`, `scMaxBufferedPosts`, `scStreamUpServerSecs`, and `serverMaxHeaderBytes` fields; their behavior remains server-owned. XMUX uses the upstream pool selector and runtime-owned clients with profile-defined request, reuse, concurrency, connection, age and keepalive settings.
- **XHTTP TLS:** ALPN may be omitted or specify `h2`, optionally alongside `http/1.1` and `h3`. As in Xray, the mixed list selects HTTP/2 rather than QUIC; application data is sent only after `h2` is negotiated. `chrome` and `firefox` use Xray's ClientHello presets, including the preset's ALPN offer. With either preset, explicit TLS version, cipher, curve or session-resumption overrides are rejected rather than ignored. An omitted fingerprint or `unsafe` uses Go TLS; this does not disable certificate checks.
- **gRPC:** `network: "grpc"`, with `serviceName` and optional `authority` and `multiMode` in `grpcSettings`. `serviceName` also accepts native custom paths. `authority` does not replace TLS `serverName`. ALPN may be omitted or set to `["h2"]`; explicit fingerprints are not supported.

This matrix excludes cleartext HTTP/2, HTTP/1.1 and HTTP/3 traffic, REALITY and ECH, XHTTP `downloadSettings`, gRPC keepalive/window overrides, and transport-specific socket overrides. Unsupported options fail during profile preparation, before any socket opens. The adapters use official Xray parsing and routing; only the transport client is SDK-owned.

`Profile.Plan()` returns the default mobile IPv4 plan when the packet inbound supplies an IPv4 gateway. The host applies the plan; a packet-stack IPv6 address does not enable a system IPv6 default route. A host that needs another interface policy can continue to supply its own interface settings.

A named `loopback` outbound with `settings.inboundTag` can re-enter native Xray routing once per flow, including from a balancer `fallbackTag`. Another loopback hop closes the flow. This does not start a listener or make an underlay dial.

## Lifecycle

Each runtime owns its XHTTP/gRPC clients, TLS ticket caches and protected sockets. Closing one flow cancels its own stream, not the shared client. `Runtime.Close` revokes the old runtime's dial scope, closes these resources, the public packet stack, Xray instance and attempt-owned port, waits for in-flight work, and restores the preceding Xray asset environment. A close error returns `engine.ErrUnconfirmed` and retains the process-wide owner to prevent another runtime from starting on top of it.
