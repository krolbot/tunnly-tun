# Tunnly Tun

A standalone host-owned mobile packet tunnel library for Xray and AmneziaWG. It does not depend on a particular app, service, or subscription format. Android supplies the original `VpnService` TUN descriptor; iOS supplies `NEPacketTunnelFlow`. The host owns routes, DNS, MTU, and VPN permissions.

## Build and integrate

- **Android 12+ (API 31+, arm64-v8a and x86_64):** consume `io.tunnly.tun:tunnly-tun-android:0.1.0` from GitHub Packages. The [distribution guide](docs/sdk-distribution.md#android) covers the required `read:packages` token and repository configuration.
- **Apple (iOS 15+, arm64 device, arm64/x86_64 simulator):** add `https://github.com/krolbot/tunnly-tun.git` at exact version `0.1.0` and link its `TunnlyTunApple` product. The remote Swift package downloads the release XCFramework and verifies its checksum.
- **Desktop Go host (Windows, Linux, macOS; amd64 and arm64):** import `github.com/krolbot/tunnly-tun/desktop`. The [desktop guide](docs/desktop.md) defines physical-interface binding, direct DNS, stop/replacement rules, the cross-build matrix, and the mobile boundary.
- **Core checks:** `GOTOOLCHAIN=local go test -race ./...` with Go 1.27.4. The tests include real local Xray TCP/UDP packet round trips and an encrypted AmneziaWG round trip to a separate peer.
- **SDK releases:** Android and Apple workflows create verified candidates only. [Promote a candidate manually](docs/sdk-distribution.md#promote-a-verified-candidate) to an immutable Maven version and GitHub Release; never replace a released version.

The host prepares a native [Xray JSON](internal/xray/README.md) or [AmneziaWG quick config](internal/awg/README.md), applies the system interface settings, and starts the session. The prepared profile reports the mobile network plan: Xray projects the packet inbound's IPv4 gateway; AWG preserves the profile and uses MTU 1280 when not specified. A session owns one engine at a time. `running` means started, not reachable. A broken packet port reports `PACKET_IO_FAILED`; the host can stop or submit a newer network epoch to retry on its existing interface. Serialize host lifecycle calls and report network changes with increasing epochs. Close original platform resources only after stopping. Apple host code supplies its underlay policy; see [gateway DNS in the iOS example](examples/ios/README.md#network-ownership-and-dns).

On Xray, the public API includes a cancellable HTTPS probe of a single outbound, an [offline probe that follows the profile's routing rules](docs/diagnostics.md#probe-an-xray-profiles-route-before-connecting), and opt-in automatic selection for one balancer. Selection changes new connections on the same core and TUN. Network changes may restart the engine on the existing system TUN. AWG does not implement these Xray selection operations. Both protocols support a [probe without system VPN and opt-in local packet capture](docs/diagnostics.md).

### Change profiles without rebuilding the system VPN

Call `session.replaceProfile` with the prepared candidate, the effective plan installed by the host, and the effective plan for the candidate. Keep the system interface open. Both plans must include the actual MTU and the same address, route, DNS, and search-domain lists in the same order. For AWG, the lists must also match `profile.networkPlan`; use the active MTU when the profile omits it. `NETWORK_PLAN_CHANGE_REQUIRED` leaves the active engine alone: for a different plan, stop, reconfigure the host interface, and start again.

```kotlin
val replacement = session.replaceProfile(candidate, installedPlan, desiredPlan)
// On a background thread, separate from the lifecycle owner:
val result = replacement.awaitResult()
```

```swift
let replacement = try session.replaceProfile(candidate, installedPlan: installedPlan, desiredPlan: desiredPlan)
// On a background queue, separate from the lifecycle owner:
let result = try replacement.wait()
```

`committed` means the candidate started, `rolledBack` means the candidate failed and the previous profile started again, and `rollbackFailed` includes both failure codes. `stopUnconfirmed` blocks any further engine start in that process; `cancelled` means Stop completed before the switch did. A wait timeout does not cancel the switch. If the physical network changes while the switch is pending, the session discards the old attempt and continues on the new network. The VPN interface stays up, but existing TCP/UDP connections may break. The engine start acknowledgement does not verify connectivity to a peer.

`state()` reports `replacingProfile` and traffic counters attached to `engineGeneration`. Counts are packets read from the TUN and writes accepted by its descriptor or packet queue. `queueDrops` counts saturation in the SDK packet pipe, not all OS or remote losses. No payloads or addresses are included.

### Recovery and errors

After a gateway or engine startup failure, the session makes up to three retries on the same physical network, with delays of 0.5, 1, and 2 seconds. A network change or stop interrupts the delay. Invalid profiles, broken packet ports, and unconfirmed cleanup are not retried automatically.

Kotlin reports SDK failures as `TunnelException` with a `TunnelErrorCode`; Swift throws `TunnelCoreError`. Use the typed value rather than parsing error text. `CONFIG_INVALID` and `UNSUPPORTED` mean the request must change, `NETWORK_UNAVAILABLE` means there is no usable current engine for the operation, and `UNDERLAY_FAILED` means the host denied socket use or failed to resolve the gateway. A probe can report `CANCELLED`, `TIMEOUT`, `PROBE_FAILED` or `NO_AVAILABLE_CANDIDATE`. `STOP_UNCONFIRMED` is not a successful stop: do not start a replacement until cleanup is confirmed. `BRIDGE_FAILURE` indicates an unexpected SDK binding failure.

## Distribution

The library source is Apache-2.0. Dependencies, including MPL-2.0 Xray and MIT AmneziaWG, keep their original licenses. Each build produces a SHA-256 manifest and a dependency/license inventory alongside its distributable. See [Third-party notices](THIRD_PARTY_NOTICES.md) and [Preparing an SDK distribution](docs/sdk-distribution.md). An SDK build does not replace signed-device and physical-network acceptance.
