// SPDX-License-Identifier: Apache-2.0
import Foundation
import Network
import TunnlyTunApple

/// Emits immutable links for the extension's currently usable physical path.
final class ProviderOwnedUnderlay {
    private final class Generation {
        private let lock = NSLock()
        private var active = true
        private let dnsInterface: UInt32?
        private let ipv4: Bool
        private let ipv6: Bool

        init(path: NWPath) {
            let physical = path.availableInterfaces.filter { interface in
                switch interface.type {
                case .wifi, .cellular, .wiredEthernet: return path.usesInterfaceType(interface.type)
                default: return false
                }
            }
            dnsInterface = physical.count == 1 ? UInt32(exactly: physical[0].index) : nil
            ipv4 = path.supportsIPv4
            ipv6 = path.supportsIPv6
        }

        func invalidate() {
            lock.lock()
            active = false
            lock.unlock()
        }

        func protects(_ fd: Int) -> Bool {
            fd >= 0 && isActive
        }

        func resolve(_ host: String) -> [String] {
            guard isActive, let dnsInterface else { return [] }
            let addresses = PhysicalGatewayDNS.resolve(host, on: dnsInterface, ipv4: ipv4, ipv6: ipv6)
            return isActive ? addresses : []
        }

        private var isActive: Bool {
            lock.lock()
            defer { lock.unlock() }
            return active
        }
    }

    private let monitor = NWPathMonitor()
    private let queue = DispatchQueue(label: "com.tunnly.tun.provider-underlay")
    private var current: Generation?
    private var lastPath: NWPath?
    private var epoch: Int64 = 0
    private var started = false
    private var onChange: ((Int64, ProviderLink?) -> Void)?

    func start(onChange: @escaping (Int64, ProviderLink?) -> Void) {
        queue.sync {
            precondition(!started)
            started = true
            self.onChange = onChange
            monitor.pathUpdateHandler = { [weak self] path in self?.publish(path) }
            monitor.start(queue: queue)
        }
    }

    func stop() {
        queue.sync {
            guard started else { return }
            started = false
            current?.invalidate()
            current = nil
            onChange = nil
            monitor.cancel()
        }
    }

    private func publish(_ path: NWPath) {
        guard started, lastPath != path else { return }
        lastPath = path
        current?.invalidate()
        epoch += 1

        let link: ProviderLink?
        if path.status == .satisfied {
            let generation = Generation(path: path)
            current = generation
            // Network Extension routes the provider's tunnel connection. The link rejects retired generations.
            link = ProviderLink(
                protect: { [weak generation] fd in generation?.protects(fd) ?? false },
                resolve: { [weak generation] host in generation?.resolve(host) ?? [] }
            )
        } else {
            current = nil
            link = nil
        }
        onChange?(epoch, link)
    }
}
