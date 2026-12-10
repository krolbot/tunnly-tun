# Third-party notices

Tunnly Tun source is licensed under Apache-2.0. The distributed SDK also contains separately licensed components. No `xtun` code, assets, or binaries are included.

- Xray-core: MPL-2.0, [source](https://github.com/XTLS/Xray-core/tree/676eaf66f8f05d4d558ee7a74b4736623d3feeb9).
- AmneziaWG Go: MIT, [source](https://github.com/amnezia-vpn/amneziawg-go/tree/v3.1.20261116).
- gVisor: Apache-2.0, used for the in-process AWG latency probe; exact source and license are recorded in the accompanying inventory.
- Go and gomobile bindings: BSD-style, exact versions recorded in the accompanying inventory.
- anet: BSD-3-Clause, [pinned fork](https://github.com/abakum/anet/tree/26109fc88d235834132e0327a97fdbe8744f883b) without private Go linker symbols on Android.
- Juju ratelimit: [LGPL-3.0 with a static and dynamic linking exception](https://github.com/juju/ratelimit/blob/v1.0.2/LICENSE). The bundle includes the upstream LGPL text and exception alongside the GNU GPL v3 text; the latter is a license notice, not an additional code dependency.

The build records the exact source revision, build tools, target Go dependency graphs and license notices. Each module entry has a Go module checksum and a `source` URL to the exact `.zip` used by Go, including the corresponding source of MPL-covered modules such as Xray-core, REALITY and gopher-luar. No patches to those modules are applied. Keep this document, the inventory and the notices with any copy of a package; the license terms of the individual components still apply.
