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
        private var gateways: [String: [String]] = [:]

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
            lock.lock()
            defer { lock.unlock() }
            guard active else { return [] }
            if !addresses.isEmpty, (gateways[host] != nil || gateways.count < 4) {
                gateways[host] = addresses.sorted()
            }
            return addresses
        }

        func refreshKnownGateways() -> Bool {
            lock.lock()
            let known = gateways
            let isActive = active
            lock.unlock()
            guard isActive, let dnsInterface else { return false }
            var refreshed: [String: [String]] = [:]
            for (host, previous) in known {
                let addresses = PhysicalGatewayDNS.resolve(host, on: dnsInterface, ipv4: ipv4, ipv6: ipv6).sorted()
                if !addresses.isEmpty, addresses != previous { refreshed[host] = addresses }
            }
            guard !refreshed.isEmpty else { return false }
            lock.lock()
            defer { lock.unlock() }
            guard active else { return false }
            for (host, addresses) in refreshed { gateways[host] = addresses }
            return true
        }

        private var isActive: Bool {
            lock.lock()
            defer { lock.unlock() }
            return active
        }
    }

    private let monitor = NWPathMonitor()
    private let queue = DispatchQueue(label: "com.tunnly.tun.provider-underlay")
    private let refreshQueue = DispatchQueue(label: "com.tunnly.tun.gateway-dns-refresh")
    private var current: Generation?
    private var lastPath: NWPath?
    private var epoch: Int64 = 0
    private var started = false
    private var onChange: ((Int64, ProviderLink?) -> Void)?
    private var refreshTimer: DispatchSourceTimer?

    func start(onChange: @escaping (Int64, ProviderLink?) -> Void) {
        queue.sync {
            precondition(!started)
            started = true
            self.onChange = onChange
            monitor.pathUpdateHandler = { [weak self] path in self?.publish(path) }
            monitor.start(queue: queue)
            let timer = DispatchSource.makeTimerSource(queue: queue)
            timer.schedule(deadline: .now() + .seconds(60), repeating: .seconds(60))
            timer.setEventHandler { [weak self] in self?.refreshKnownGateways() }
            refreshTimer = timer
            timer.resume()
        }
    }

    func stop() {
        queue.sync {
            guard started else { return }
            started = false
            current?.invalidate()
            current = nil
            onChange = nil
            refreshTimer?.cancel()
            refreshTimer = nil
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
            link = self.link(for: generation)
        } else {
            current = nil
            link = nil
        }
        onChange?(epoch, link)
    }

    private func refreshKnownGateways() {
        guard let generation = current else { return }
        // shortcut: refreshes up to four resolved gateway hosts once a minute; use a public DNS-change event if Apple adds one.
        refreshQueue.async { [weak self, weak generation] in
            guard let self, let generation, generation.refreshKnownGateways() else { return }
            self.queue.async {
                guard self.started, self.current === generation, let path = self.lastPath else { return }
                generation.invalidate()
                let next = Generation(path: path)
                self.current = next
                self.epoch += 1
                self.onChange?(self.epoch, self.link(for: next))
            }
        }
    }

    private func link(for generation: Generation) -> ProviderLink {
        ProviderLink(
            protect: { [weak generation] fd in generation?.protects(fd) ?? false },
            resolve: { [weak generation] host in generation?.resolve(host) ?? [] }
        )
    }
}
