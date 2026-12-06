// SPDX-License-Identifier: Apache-2.0
import Foundation
import Network
import TunnlyTunApple

/// Emits immutable links for the extension's currently usable physical path.
final class ProviderOwnedUnderlay {
    private final class Generation {
        private let lock = NSLock()
        private var active = true

        func invalidate() {
            lock.lock()
            active = false
            lock.unlock()
        }

        func protects(_ fd: Int) -> Bool {
            lock.lock()
            defer { lock.unlock() }
            return active && fd >= 0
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
            let generation = Generation()
            current = generation
            // iOS exposes no VpnService-style FD protection or path-bound resolver for Go sockets.
            link = ProviderLink(
                protect: { [weak generation] fd in generation?.protects(fd) ?? false },
                resolve: { _ in [] }
            )
        } else {
            current = nil
            link = nil
        }
        onChange?(epoch, link)
    }
}
