# Tunnly Tun

A standalone host-owned mobile packet tunnel library for Xray and AmneziaWG. It does not depend on a particular app, service, or subscription format. Android supplies the original `VpnService` TUN descriptor; iOS supplies `NEPacketTunnelFlow`. The host owns routes, DNS, MTU, and VPN permissions.

## Build and integrate

- **Android 12+ (API 31+, arm64-v8a and x86_64):** use the [Android build instructions](android/README.md) to produce `dist/tunnly-tun-android.aar`. The [sample](examples/android/README.md) depends only on that AAR.
- **Apple (iOS 15+, arm64 device, arm64/x86_64 simulator):** use the [iOS build instructions](examples/ios/README.md) to produce `dist/TunnlyTunApple.xcframework`. The sample extension consumes the same framework.
- **Core checks:** `GOTOOLCHAIN=local go test -race ./...` with Go 1.27.4. The tests include real local Xray TCP/UDP packet round trips and an encrypted AmneziaWG round trip to a separate peer.

The host prepares a native [Xray JSON](internal/xray/README.md) or [AmneziaWG quick config](internal/awg/README.md), applies the system interface settings, and starts the session. AWG supplies the settings as a plan; for Xray the host supplies them. A session owns one engine at a time. `running` means started, not reachable. A broken packet port reports `PACKET_IO_FAILED`; the host can stop or submit a newer network epoch to retry on its existing interface. Serialize host lifecycle calls and report network changes with increasing epochs. Stop before replacing the prepared profile; close original platform resources only after stopping. Apple host code supplies its underlay policy; see [gateway DNS in the iOS example](examples/ios/README.md#network-ownership-and-dns).

On Xray, the public API includes a cancellable HTTPS probe of a single outbound and automatic selection for one balancer. Selection changes new connections on the same core and TUN. Network changes may restart the engine on the existing system TUN. AWG does not implement these Xray selection operations.

After a gateway or engine startup failure, the session makes up to three retries on the same physical network, with delays of 0.5, 1, and 2 seconds. A network change or stop interrupts the delay. Invalid profiles, broken packet ports, and unconfirmed cleanup are not retried automatically.

Kotlin reports SDK failures as `TunnelException` with a `TunnelErrorCode`; Swift throws `TunnelCoreError`. Use the typed value rather than parsing error text. `CONFIG_INVALID` and `UNSUPPORTED` mean the request must change, `NETWORK_UNAVAILABLE` means there is no usable current engine for the operation, and `UNDERLAY_FAILED` means the host denied socket use or failed to resolve the gateway. A probe can report `CANCELLED`, `TIMEOUT`, `PROBE_FAILED` or `NO_AVAILABLE_CANDIDATE`. `STOP_UNCONFIRMED` is not a successful stop: do not start a replacement until cleanup is confirmed. `BRIDGE_FAILURE` indicates an unexpected SDK binding failure.

## Distribution

The library source is Apache-2.0. Dependencies, including MPL-2.0 Xray and MIT AmneziaWG, keep their original licenses. Each build produces a SHA-256 manifest and a dependency/license inventory alongside its distributable. See [Third-party notices](THIRD_PARTY_NOTICES.md) and [Preparing an SDK distribution](docs/sdk-distribution.md). An SDK build does not replace signed-device and physical-network acceptance.
