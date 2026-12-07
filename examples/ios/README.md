# iOS host example

This example shows a `NEPacketTunnelProvider` host. To run it on a device, sign both the host and the extension. It imports a profile envelope from Files; no credential or test key is bundled in the project.

## Build the prebuilt SDK

On macOS, install Go 1.27.4, Python 3.11+, Xcode, and XcodeGen. From a clean checkout:

```sh
./scripts/build-apple.sh
```

The command builds `dist/TunnlyTunApple.xcframework`, including the Go core, and `dist/TunnlyTunApple.zip` with notices and hashes. The sample links only this prebuilt artifact. Copy it into the sample and generate the project:

```sh
rm -rf examples/ios/Frameworks/TunnlyTunApple.xcframework
cp -R dist/TunnlyTunApple.xcframework examples/ios/Frameworks/
cd examples/ios
xcodegen generate
open TunnlyTunHost.xcodeproj
```

Set a real development team, app-group identifier, host bundle ID, and matching extension bundle ID in `project.yml`. The Apple Network Extension entitlement must be enabled for that App ID.

For an unsigned CI archive after the copy and generation steps above, run from `examples/ios`:

```sh
xcodebuild -project TunnlyTunHost.xcodeproj -scheme Host -configuration Release -sdk iphoneos -archivePath ../../dist/TunnlyTunHost.xcarchive archive CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY=""
```

## Network ownership and DNS

`ProviderOwnedUnderlay` uses `NWPathMonitor` to create one immutable link generation for each usable physical path. It ignores identical path snapshots. The sample does not observe DNS-only changes on iOS because its first-hop resolver is disabled. The public packet interface remains `NEPacketTunnelFlow`; the sample never scans for or adopts a tunnel file descriptor.

Network Extension has no public equivalent of Android's socket-protection API, nor a public resolver that binds arbitrary Go sockets to a selected `NWPath`. The sample therefore fails closed for names: its resolver returns no addresses, so all AmneziaWG peer endpoints and Xray remote gateways must be literal IPv4 or IPv6 addresses. The core accepts literal endpoints without calling the resolver. A hostname makes startup or the outbound dial fail instead of using VPN DNS or a system DNS fallback.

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
    "mtu": 1400
  }
}
```

`raw` is the native Xray JSON or AmneziaWG quick-config. For Xray supply `interfacePlan` and replace the example DNS address with a resolver reachable via your test outbound. The Xray JSON itself also needs [explicit routed `dns.servers`](../../internal/xray/README.md); the host's `interfacePlan.dns` does not replace them. For AWG omit `interfacePlan`; the core returns the settings from the quick config. If AWG omits `MTU`, the example uses 1280 for both the system interface and the engine. A route or DNS server whose IP family has no tunnel address is rejected. The optional `assets` field names an extension-readable geodata directory. Keep imported credentials out of Git and logs.

`PacketFlowAdapter` keeps exactly one outstanding `readPackets` request. On stop/restart it fences input by `PacketPipe.Generation`, drops a late prior callback before issuing the next read, and treats `writePackets == false` as a terminal packet-flow failure.

For the same Xray probe and automatic selection checks as in the [Android example](../android/README.md), import a profile with optional `diagnostics` (`url`, `expectedStatus`, `tag`, `balancer`), then connect or reconnect before using the controls. The app sends commands to the extension over `NETunnelProviderSession`; the extension calls the public Swift SDK on the running session. Use **Read tunnel state** to compare engine generations and **Cancel measurement** to stop a pending probe without disabling automatic selection.
