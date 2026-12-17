# Desktop Go package

`github.com/krolbot/tunnly-tun/desktop` is a native Go package for Windows,
Linux, and macOS. It creates one system TUN device and connects it to the
existing Xray or AmneziaWG session API. It is not a GUI, installer, route
manager, or replacement for an Android `VpnService` or Apple packet flow.

## Build matrix

Use Go 1.27.4 and build each supported target without changing module files:

```sh
for os in windows darwin linux; do
  for arch in amd64 arm64; do
    GOOS="$os" GOARCH="$arch" go build -mod=readonly ./desktop
  done
done
```

A successful cross-build proves that the Go package and its native bindings
compile. It does not prove a driver installation, privileges, or physical
network traffic on that operating system.

## Host lifecycle

The host owns network permissions and applies `Device.Plan()` to the interface
reported by `Device.Name()`. It must discover the current physical interface
and its upstream DNS servers before routes or DNS are redirected to the TUN.
`NewLink` snapshots that physical path; `Start` passes it to every gateway
socket and DNS lookup.

```go
physical, err := desktop.NewLink(iface.Index, upstreamDNS)
if err != nil { /* keep the tunnel stopped */ }

device, err := desktop.Open("xray", rawConfig, assets)
if err != nil { /* report configuration or device failure */ }

plan := device.Plan()
// Configure only device.Name() with plan. The host owns routes and DNS.
session, err := device.Start(physical)
if err != nil { /* undo the host's own network transaction, then Close */ }
_ = session
```

`NewLink` requires an active interface and one to three concrete upstream DNS
addresses. It does not use the OS resolver. DNS uses UDP first, retries a
truncated reply over TCP, and both transports bind to the supplied interface.
If interface binding, DNS, or socket protection fails, the SDK reports an
underlay failure; it never falls back to the default route. A changed physical
network requires a new `Link` and a strictly increasing
`session.UpdateNetwork(epoch, link)`.

The device is single-use. Call `Device.Stop(ctx)` or `Device.Close()` exactly
once from the lifecycle owner. A context deadline only stops waiting: teardown
continues and `Done()` closes only after the TUN, packet pipe, and session have
finished. Do not create a replacement device until that completion is observed.

`session.ReplaceProfile` preserves the same system device only when the host's
installed and desired plans are identical, including MTU, addresses, routes,
DNS, and search domains. Otherwise it returns `NETWORK_PLAN_CHANGE_REQUIRED`;
stop the device, roll back or replace the host-owned network transaction, and
open a new device. It never runs two engines at once, drops stale packet
batches after an epoch/profile change, and returns the committed, rolled-back,
cancelled, or unconfirmed-stop result through `Replacement`.

## Mobile boundary

The `desktop` package is compiled only for `windows`, `linux`, and `darwin`
and is excluded from Android and iOS builds. Android continues to supply its
`VpnService` descriptor, and iOS continues to supply `NEPacketTunnelFlow`
through `./mobile`; neither mobile binding exposes or requires a desktop TUN,
physical-interface binding, or desktop DNS resolver. Build mobile artifacts
from `./mobile`, not `./desktop`.
