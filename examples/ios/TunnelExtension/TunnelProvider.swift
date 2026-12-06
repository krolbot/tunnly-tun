// SPDX-License-Identifier: Apache-2.0
import Foundation
import NetworkExtension
import TunnlyTunApple

final class TunnelProvider: NEPacketTunnelProvider {
    private struct PendingStart {
        let id = UUID()
        let profile: PreparedTunnelProfile
        let mtu: Int
        let completion: (Error?) -> Void
    }

    private let lifecycleQueue = DispatchQueue(label: "com.tunnly.tun.provider.lifecycle")
    private lazy var session = TunnelSession(
        packetFlow: packetFlow,
        failureQueue: lifecycleQueue,
        onPacketFlowFailure: { [weak self] error in self?.cancelTunnelWithError(error) }
    )
    private var underlay: ProviderOwnedUnderlay?
    private var pendingStart: PendingStart?
    private var stopping = false

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        lifecycleQueue.async { [weak self] in
            self?.beginStart(completionHandler)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        lifecycleQueue.async { [weak self] in
            guard let self else {
                completionHandler()
                return
            }
            self.stopping = true
            self.underlay?.stop()
            self.underlay = nil
            self.completePending(ProviderError.cancelled)
            do {
                try self.session.stop()
            } catch {
                self.cancelTunnelWithError(error)
            }
            completionHandler()
        }
    }

    private func beginStart(_ completion: @escaping (Error?) -> Void) {
        do {
            guard pendingStart == nil, session.state() == nil else { throw TunnelCoreError.alreadyStarted }
            stopping = false
            let configuration = try ImportedTunnelStore.load()
            let profile = try TunnelCore.prepare(
                kind: configuration.kind,
                raw: configuration.raw,
                assets: configuration.assets ?? ""
            )
            let plan: TunnelNetworkPlan
            if configuration.kind == "xray", let hostPlan = configuration.interfacePlan {
                plan = TunnelNetworkPlan(addresses: hostPlan.addresses, routes: hostPlan.routes, dns: hostPlan.dns, mtu: hostPlan.mtu)
            } else {
                plan = try profile.networkPlan()
            }
            let settings = try TunnelSettings.make(from: plan)
            let pending = PendingStart(profile: profile, mtu: plan.mtu, completion: completion)
            pendingStart = pending

            setTunnelNetworkSettings(settings) { [weak self] error in
                self?.lifecycleQueue.async {
                    guard let self, self.pendingStart?.id == pending.id else { return }
                    guard error == nil else {
                        self.completePending(error)
                        return
                    }
                    guard !self.stopping else {
                        self.completePending(ProviderError.cancelled)
                        return
                    }
                    let underlay = ProviderOwnedUnderlay()
                    self.underlay = underlay
                    underlay.start { [weak self, weak underlay] epoch, link in
                        self?.lifecycleQueue.async { [weak self, weak underlay] in
                            guard let self, let underlay, self.underlay === underlay else { return }
                            self.networkDidChange(epoch: epoch, link: link)
                        }
                    }
                }
            }
        } catch {
            completion(error)
        }
    }

    private func networkDidChange(epoch: Int64, link: ProviderLink?) {
        guard !stopping else { return }
        if session.state() != nil {
            do {
                try session.updateNetwork(epoch: epoch, link: link)
            } catch {
                cancelTunnelWithError(error)
            }
            return
        }

        guard let pendingStart else { return }
        guard let link else {
            underlay?.stop()
            underlay = nil
            completePending(ProviderError.noUsableNetwork)
            return
        }

        do {
            try session.start(profile: pendingStart.profile, mtu: pendingStart.mtu, link: link)
            completePending(nil)
        } catch {
            underlay?.stop()
            underlay = nil
            completePending(error)
        }
    }

    private func completePending(_ error: Error?) {
        guard let pendingStart else { return }
        self.pendingStart = nil
        pendingStart.completion(error)
    }
}

private enum ProviderError: LocalizedError {
    case cancelled
    case noUsableNetwork

    var errorDescription: String? {
        switch self {
        case .cancelled:
            return "The tunnel was stopped before it finished starting."
        case .noUsableNetwork:
            return "No usable physical network is available."
        }
    }
}
