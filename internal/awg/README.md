# AmneziaWG adapter

`awg.Prepare` accepts AmneziaWG quick-config 3.1 text. It parses once and exposes only the host-facing network plan:

```go
profile, err := awg.Prepare(config)
plan := profile.Plan() // Addresses, Routes, DNS, SearchDomains, MTU; never keys
runtime, err := profile.Start(ctx, port, underlay, plan.MTU)
```

`Start` owns the supplied `engine.Port` for that attempt and may close it. `Runtime.Close` closes only the attempt port and its AWG sockets; it does not own the host VPN. Endpoint names are resolved through `engine.Underlay.Resolve`; no system resolver is used. Resolved addresses are tried in order, one per handshake retry, until an authenticated response pins the peer endpoint. Every UDP socket is protected through `Underlay.Protect` before bind publication. A failure opening or protecting either family closes any socket opened by that attempt, and `Up` is not reached, so no peer keepalive is emitted.

## Supported quick-config fields

The parser rejects unknown fields, empty values, duplicate singular fields, malformed keys and IP values. Comments beginning with `#` and full-line `;` comments are accepted. Lists are comma-separated.

| Section | quick-config field | Consumer |
| --- | --- | --- |
| `Interface` | `PrivateKey` | `private_key` UAPI |
| `Interface` | `Address` | `NetworkPlan.Addresses` |
| `Interface` | `DNS` | `NetworkPlan.DNS` |
| `Interface` | `MTU` | `NetworkPlan.MTU`, or the explicit `Start` MTU |
| `Interface` | `ListenPort` | `listen_port` UAPI |
| `Interface` | `Jc`, `Jmin`, `Jmax` | `jc`, `jmin`, `jmax` UAPI |
| `Interface` | `S1`–`S4` | `s1`–`s4` UAPI |
| `Interface` | `H1`–`H4` | `h1`–`h4` UAPI |
| `Interface` | `I1`–`I5` | `i1`–`i5` UAPI |
| `Interface` | `HeaderProtectionKey` | `header_protection_key` UAPI |
| `Interface` | `ContentPaddingAddition` | `content_padding_addition` UAPI |
| `Interface` | `RekeyAfterTime`, `RekeyTimeout`, `RejectAfterTime`, `KeepaliveTimeout`, `MaxHandshakeAttempts` | corresponding snake-case UAPI fields |
| `Interface` | `RandomTrailers`, `DisableCookies` | `random_trailers`, `disable_cookies` UAPI |
| `Peer` | `PublicKey`, `PresharedKey` | `public_key`, `preshared_key` UAPI |
| `Peer` | `Endpoint` | resolved to a numeric `endpoint` UAPI value through the supplied underlay |
| `Peer` | `AllowedIPs` | peer-local `allowed_ip` UAPI and unioned `NetworkPlan.Routes` |
| `Peer` | `PersistentKeepalive` | `persistent_keepalive_interval` UAPI |

The parser deliberately does not accept shell hooks, routing-table controls, `FwMark`, `SaveConfig`, or client-specific options. The host applies `NetworkPlan` before starting the engine.

## Pinned UAPI

The supported UAPI fields above are verified against `github.com/amnezia-vpn/amneziawg-go/v3 v3.1.20261116`, specifically its `device/uapi.go`. The adapter uses that package's public `tun.Device`, `conn.Bind`, `device.NewDevice`, `IpcSet`, `Up`, and `Close` primitives; it does not copy upstream source.
