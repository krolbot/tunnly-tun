# iOS host example

This example shows a `NEPacketTunnelProvider` host. To run it on a device, sign both the host and the extension. It imports a profile envelope from Files; no credential or test key is bundled in the project.

## Build the prebuilt SDK

On macOS, install Go 1.27.4, Python 3.11+, Xcode, and XcodeGen. From a clean checkout:

```sh
./scripts/build-apple.sh
```

The command builds `dist/TunnlyTunApple.xcframework`, including the Go core, and `dist/TunnlyTunApple.zip` with notices and hashes. The sample links the prebuilt framework through its local Swift package. Extract the bundle and generate the project:

```sh
rm -rf examples/ios/Frameworks/TunnlyTunApple.xcframework
unzip -o dist/TunnlyTunApple.zip Package.swift 'TunnlyTunApple.xcframework/*' -d examples/ios/Frameworks
cd examples/ios
xcodegen generate
open TunnlyTunHost.xcodeproj
```

Set a real development team, app-group identifier, keychain access group, host bundle ID, and matching extension bundle ID in `project.yml`. Authorize the same keychain access group for both targets, and enable the Apple Network Extension entitlement for the extension App ID.

For an unsigned CI archive after the copy and generation steps above, run from `examples/ios`:

```sh
xcodebuild -project TunnlyTunHost.xcodeproj -scheme Host -configuration Release -sdk iphoneos -archivePath ../../dist/TunnlyTunHost.xcarchive archive CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY=""
```

## Network ownership and DNS

`ProviderOwnedUnderlay` uses `NWPathMonitor` to create one link generation per usable path. It rejects answers from a retired generation and ignores identical path snapshots. The public packet interface is `NEPacketTunnelFlow`; the sample never scans for or adopts a tunnel file descriptor.

During startup, the provider waits for a usable physical path within the existing 15-second deadline rather than rejecting the first offline snapshot.

The provider uses ordinary sockets in the Network Extension process for tunnel transport. For a first-hop gateway hostname, the sample calls `DNSServiceGetAddrInfo` scoped to the interface index of a single identifiable Wi-Fi, Ethernet, or cellular path. It asks for the IP families the path supports and waits up to two seconds. Use a fully qualified unicast DNS name (ASCII or Punycode), or a literal IPv4/IPv6 address. If the physical interface is ambiguous or the lookup returns no usable addresses, startup or the outbound dial fails with `UNDERLAY_FAILED` rather than querying the tunnel DNS or an unscoped resolver.

`NWPathMonitor` does not expose a DNS-server-list event. The provider rechecks the gateway names looked up on the current physical path, including names with no initial answer, oldest due first. It uses the returned TTL with a 5–60 second refresh interval and processes up to four due names per batch without overlapping batches. Two consistent observations of changed records, confirmed record loss, or recovery after a failed gateway lookup create a new network epoch on the same TUN. A timeout does not erase the last observed record set, and a duplicate or reordered answer does not restart the engine. A dial always uses its scoped lookup result, never the watch's previous records. Changing DNS servers without changing their gateway answers does not restart the engine.

## Import format

Import a JSON file such as:

```json
{
  "kind": "xray",
  "raw": "{...}",
  "interfacePlan": {
    "addresses": ["198.18.0.1/30"],
    "routes": ["0.0.0.0/0"],
    "dns": ["192.0.2.53"],
    "searchDomains": ["example.net"],
    "mtu": 1400
  }
}
```

`raw` is the native Xray JSON or AmneziaWG quick-config. For Xray supply `interfacePlan` and replace the example DNS address with a resolver reachable via your outbound. `searchDomains` is optional and applies to the host's tunnel DNS, not to the gateway lookup. The Xray JSON itself also needs [explicit routed `dns.servers`](../../internal/xray/README.md); the host's `interfacePlan.dns` does not replace them. For AWG omit `interfacePlan`; the core returns the settings from the quick config. If AWG omits `MTU`, the example uses 1280 for both the system interface and the engine. A route or DNS server whose IP family has no tunnel address is rejected. The optional `assets` field names an extension-readable geodata directory. Keep imported credentials out of Git and logs.

`PacketFlowAdapter` keeps exactly one outstanding `readPackets` request. On stop/restart it fences input by `PacketPipe.Generation`, drops a late prior callback before issuing the next read, and treats `writePackets == false` as a terminal packet-flow failure.

For the same Xray probe and automatic selection checks as in the [Android example](../android/README.md), import a profile with optional `diagnostics` (`url`, `expectedStatus`, `tag`, `balancer`), then connect or reconnect before using the controls. While connected, importing a profile sends it to the extension over `NETunnelProviderSession` and uses `replaceProfile` on the existing tunnel. The replacement is saved only after it commits; an incompatible plan, rollback, or failed protected-storage write leaves the prior imported profile intact. When disconnected, importing saves it for the next connection. The extension calls the public Swift SDK on the running session. Use **Read tunnel state** to compare engine generations and **Cancel measurement** to stop a pending probe without disabling automatic selection.
