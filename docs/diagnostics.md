# Latency and local traffic profiling

## Probe a location before connecting

`TunnlyTun.probeOffline` (Kotlin) and `TunnelCore.probeOffline` (Swift) send one HTTPS request through a prepared profile, without creating a system VPN or asking for VPN permission. Pass the tag of the Xray outbound to measure, or pass a numeric destination IP for AmneziaWG. AWG sends to that IP **inside** the tunnel and still verifies the certificate against the URL hostname, which also supplies SNI and `Host`. There is no system DNS lookup for that AWG destination. Gateway lookups still use the host's physical network. The application supplies the endpoint, not the SDK.

```kotlin
val probe = TunnlyTun.probeOffline(
    profile, connectivityManager, physicalNetwork,
    url = "https://your-probe.example/generate_204",
    outboundTag = "proxy",
)
// On a worker thread:
val milliseconds = probe.awaitLatencyMs()
```

```swift
let probe = try TunnelCore.probeOffline(
    profile, link: physicalLink,
    url: "https://your-probe.example/generate_204", outboundTag: "proxy"
)
// On a worker queue:
let milliseconds = try probe.wait()
```

The returned time includes cold start and runs through receipt of the verified response headers. A matching 2xx status is required (204 by default); redirects do not count. This is not ICMP and does not report link throughput. Unknown Xray tags fail rather than falling back to the default outbound. A profile that explicitly selects a direct outbound measures that direct path, not a proxy. The deadline covers the request; the result is delivered after runtime cleanup. Call `cancel()` if the host loses or replaces the physical link, or no longer needs the result.

Only one engine runs per process: queue probes sequentially and cancel/await the current one before connecting. A live tunnel in the process makes an offline probe return `BUSY`; for Xray, use the session's `probe` to test an outbound in that live tunnel. On Android pass a non-VPN `Network` and declare normal `ACCESS_NETWORK_STATE` and `INTERNET` permissions. On iOS pass an appropriate `ProviderLink` from the process invoking the probe. Do not start an offline probe while the app's VPN is on in a different process: the SDK ownership guard is process-local.

## Profile traffic on a running session

- **Xray flows:** `startFlowCapture(maxFlows:)` observes new flows from when it is enabled. `snapshotJSON()` in Swift or `snapshotJson()` in Kotlin returns `generation`, `active`, `lost` (missed or evicted records) and the `flows` array. Each entry has `ID`, `Network`, `Source`, `OriginalDestination`, `Uplink`, `Downlink`, `StartedAt` and `State`. `Target`, `RouteTarget`, `Outbound`, `RoutedAt` and `ClosedAt` describe observations available after dispatch, not successful delivery. State is `open`, `closed`, or `cancelled`; an empty routing field or zero timestamp means not observed. `closeFlow(id)` acts on one live flow belonging to that handle and returns whether cancellation was requested. Stop freezes the snapshot without stopping network traffic. AWG has no Xray flow table.
- **Xray and AWG raw capture:** `startPacketCapture` is a separate, explicit opt-in. The SDK keeps IP packets from both directions in a bounded in-memory ring. Set the snapshot length to at least the effective TUN MTU to retain complete packets; the ring has an 8 MiB data budget and a 4096 packet limit. `stats()` (Swift: `try stats()`) reports the engine generation and seen, truncated, lost, and pending counts. `drainPcapng` (Kotlin) / `drainPCAPNG` (Swift) consumes up to the requested count and 256 KiB, returning a complete PCAPNG section with `fromTun` and `toTun` interfaces. It returns empty when no records are pending. Sections can be concatenated for one capture file. `stop()` leaves buffered records available; `discard()` releases them.

Captures do not follow a replacement or a physical-network restart into a new engine generation. Create new handles if the user still wants to collect. Captured addresses and bytes are not redacted: a local decoder can show HTTP URLs and messages if present in plaintext and retained by the capture. TLS/QUIC/E2EE bodies and encrypted URL paths remain encrypted; packet truncation or loss can also make reconstruction impossible. The SDK does not log, store on disk, or upload either capture. The host can inspect and save it locally and should let the user choose whether and where to send it, separately from standard logs and analytics.
