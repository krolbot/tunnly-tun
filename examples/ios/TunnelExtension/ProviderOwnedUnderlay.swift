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
        private var watch: GatewayDNSWatch

        init(path: NWPath, watch: GatewayDNSWatch) {
            let physical = path.availableInterfaces.filter { interface in
                switch interface.type {
                case .wifi, .cellular, .wiredEthernet: return path.usesInterfaceType(interface.type)
                default: return false
                }
            }
            dnsInterface = physical.count == 1 ? UInt32(exactly: physical[0].index) : nil
            ipv4 = path.supportsIPv4
            ipv6 = path.supportsIPv6
            self.watch = watch
        }

        func invalidate() {
            lock.lock()
            active = false
            lock.unlock()
        }

        func protects(_ fd: Int) -> Bool {
            lock.lock()
            defer { lock.unlock() }
            return fd >= 0 && active
        }

        func resolve(_ host: String) -> [String] {
            guard let name = PhysicalGatewayDNS.unicastName(host), let dnsInterface,
                  let lookup = begin(name) else { return [] }
            let answer = PhysicalGatewayDNS.resolve(name, on: dnsInterface, ipv4: ipv4, ipv6: ipv6)
            lock.lock()
            defer { lock.unlock() }
            guard active else { return [] }
            _ = watch.record(answer, for: lookup, onDemand: true, at: .now())
            // Return only this query's own data, never the watch's previous answers.
            return answer.addresses
        }

        func refreshDueGateways() -> GatewayDNSWatch? {
            guard let dnsInterface else { return nil }
            for name in dueNames() {
                guard let lookup = begin(name) else { return nil }
                let answer = PhysicalGatewayDNS.resolve(name, on: dnsInterface, ipv4: ipv4, ipv6: ipv6)
                if let changed = applyRefresh(answer, for: lookup) { return changed }
            }
            return nil
        }

        private func dueNames() -> [String] {
            lock.lock()
            defer { lock.unlock() }
            return active ? watch.dueNames(at: .now(), limit: 4) : []
        }

        private func begin(_ name: String) -> GatewayDNSWatch.Lookup? {
            lock.lock()
            defer { lock.unlock() }
            return active ? watch.begin(name) : nil
        }

        private func applyRefresh(_ answer: GatewayDNSAnswer, for lookup: GatewayDNSWatch.Lookup) -> GatewayDNSWatch? {
            lock.lock()
            defer { lock.unlock() }
            guard active, watch.record(answer, for: lookup, onDemand: false, at: .now()) == .changed else { return nil }
            active = false
            return watch
        }
    }

    private let monitor = NWPathMonitor()
    private let queue = DispatchQueue(label: "com.tunnly.tun.provider-underlay")
    private let refreshQueue = DispatchQueue(label: "com.tunnly.tun.gateway-dns-refresh")
    private var current: Generation?
    private var lastPath: NWPath?
    private var epoch: Int64 = 0
    private var started = false
    private var refreshing = false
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
            timer.schedule(deadline: .now() + .seconds(2), repeating: .seconds(2), leeway: .milliseconds(500))
            timer.setEventHandler { [weak self] in self?.refreshGateways() }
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
            lastPath = nil
            onChange = nil
            refreshTimer?.cancel()
            refreshTimer = nil
            monitor.cancel()
        }
    }

    private func publish(_ path: NWPath) {
        guard started, lastPath != path else { return }
        lastPath = path
        publishGeneration(path)
    }

    private func publishGeneration(_ path: NWPath, watch: GatewayDNSWatch = GatewayDNSWatch()) {
        current?.invalidate()
        epoch += 1
        let link: ProviderLink?
        if path.status == .satisfied {
            let generation = Generation(path: path, watch: watch)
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

    private func refreshGateways() {
        guard started, !refreshing, let generation = current else { return }
        refreshing = true
        refreshQueue.async { [weak self, weak generation] in
            guard let self else { return }
            let watch = generation?.refreshDueGateways()
            self.queue.async {
                self.refreshing = false
                guard self.started, let generation, self.current === generation,
                      let watch, let path = self.lastPath else { return }
                self.publishGeneration(path, watch: watch)
            }
        }
    }
}
