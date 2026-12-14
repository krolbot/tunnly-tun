# Latency and local traffic profiling

## Probe an outbound before connecting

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

## Application-owned balancer override

`TunnelSession.setBalancerOverride` in Kotlin and Swift changes a named Xray balancer only in the expected running engine generation. An empty outbound tag restores the profile's strategy. The target must belong to the balancer's selector or be its configured fallback. Explicit overrides are cleared by engine replacement and cannot be combined with `StartAuto`. Use a tagged `probe` to test a specific candidate before requesting an override, and confirm actual traffic through the VPN separately.

## Probe an Xray profile's route before connecting

Use `TunnlyTun.probeOfflineRoute(profile, connectivityManager, physicalNetwork, url)` on Kotlin or `try TunnelCore.probeOfflineRoute(profile, link: physicalLink, url: url)` on Swift. Unlike `probeOffline` with an outbound tag, Xray routes this HTTPS request using the prepared TUN inbound's tag and the profile's routing rules. A matching rule can use a balancer, a direct route, or another outbound. Xray's default route still applies when appropriate; the SDK adds no fallback or balancer override.

The result measures one verified response, not the fastest candidate or the state of a running VPN. No TUN, listener, or device source address is created. The probe does not wait for observatory warm-up or retry the request. The timeout covers cold start, but the reported latency starts after the engine has started. Ownership, cancellation, physical link, and response validation work as for `probeOffline`. AmneziaWG does not support this Xray-specific operation.

## Session diagnostics

`session.diagnostics` is the single interface for the native journal, flow profiler and packet capture. The same handle survives engine replacement and remains readable after stop. On Swift it becomes available after a successful `start` call.

- **Journal:** `readEventsJson(after, limit)` in Kotlin or `readEventsJSON(after:limit:)` in Swift returns `{events, next, lost}`. Start at cursor `0` and pass `next` to read more. Each event identifies its time, engine, engine generation, network epoch, level and kind. The ring retains 512 entries; individual messages are limited to 2 KiB. Info and higher are collected by default. `setLogLevel` changes collection without restarting the engine. Xray profile log paths are not opened; AmneziaWG log arguments are omitted because upstream passes sensitive material through that interface.
- **Profiler:** `configureCapture(maxFlows, maxPackets, snapLength)` opts in on the current running generation. Zero disables the corresponding capture; pass a zero snapshot length if packet capture is disabled. `snapshotJson()` / `snapshotJSON()` reports session state and the retained flow and packet observations. Xray tracks newly opened flows, observed routes, byte counts, timing, reported failure stage and class, and DNS exchanges observed on that same TCP/UDP port-53 flow. It cannot attach encrypted DNS, or infer which DNS answer led to another connection. Android `configureAppCapture(maxFlows, vpnService)` enables flow-only capture with the original TCP/UDP socket owner (`OwnerUID` when available). `Network` is `tcp` or `udp`. An empty routing field or zero timestamp means not observed. `closeFlow(generation, id)` acts only on a live flow from the specified generation. AmneziaWG does not expose a flow table.
- **Packets:** Both engines support raw IP capture. Use a snapshot length of at least the TUN MTU for complete packets. The ring holds up to 4096 packets within an 8 MiB data budget. `drainPcapng` / `drainPCAPNG` consumes up to the requested count and 256 KiB per call, returning a complete PCAPNG section (`fromTun` and `toTun`) or empty bytes when nothing is pending. Sections can be concatenated. Stopping capture leaves retained packets drainable until another capture replaces them.

Flow and packet capture do not automatically restart in a new engine generation. The journal spans generations. Addresses, native messages and captured bytes can contain sensitive data. Plaintext URLs and payloads may be visible; TLS/QUIC/E2EE bodies and encrypted URL paths remain encrypted. The SDK does not write diagnostics to disk or upload them. The host decides whether to inspect, save or export them.
