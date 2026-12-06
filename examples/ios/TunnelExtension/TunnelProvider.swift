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
            guard let self else { return completionHandler(ProviderError.cancelled) }
            self.beginStart(completionHandler)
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
            guard pendingStart == nil, !session.isStarted else { throw TunnelCoreError.alreadyStarted }
            stopping = false
            let configuration = try ImportedTunnelStore.load()
            guard let kind = TunnelProfileKind(rawValue: configuration.kind) else {
                throw ProviderError.unsupportedProfile
            }
            let profile = try TunnelCore.prepare(
                kind: kind,
                raw: configuration.raw,
                assets: configuration.assets ?? ""
            )
            let plan: TunnelNetworkPlan
            if kind == .xray, let hostPlan = configuration.interfacePlan {
                plan = TunnelNetworkPlan(addresses: hostPlan.addresses, routes: hostPlan.routes, dns: hostPlan.dns, mtu: hostPlan.mtu)
            } else {
                plan = profile.networkPlan
            }
            let settings = try TunnelSettings.make(from: plan)
            let pending = PendingStart(profile: profile, mtu: plan.mtu, completion: completion)
            pendingStart = pending
            let id = pending.id
            lifecycleQueue.asyncAfter(deadline: .now() + .seconds(15)) { [weak self] in
                guard let self, self.pendingStart?.id == id else { return }
                self.failStart(ProviderError.startTimeout)
            }

            setTunnelNetworkSettings(settings) { [weak self] error in
                self?.lifecycleQueue.async {
                    guard let self, self.pendingStart?.id == id else { return }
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
        if session.isStarted {
            do {
                try session.updateNetwork(epoch: epoch, link: link)
            } catch {
                if pendingStart != nil {
                    failStart(error)
                } else {
                    cancelTunnelWithError(error)
                }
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
            checkStartup(pendingStart.id)
        } catch {
            failStart(error)
        }
    }

    private func checkStartup(_ id: UUID) {
        guard pendingStart?.id == id else { return }
        guard let state = try? session.state() else {
            failStart(ProviderError.invalidState)
            return
        }
        switch state.status {
        case .running: completePending(nil)
        case .failed: failStart(TunnelCoreError.bridge(state.error ?? "Engine start failed."))
        default:
            lifecycleQueue.asyncAfter(deadline: .now() + .milliseconds(50)) { [weak self] in
                self?.checkStartup(id)
            }
        }
    }

    private func failStart(_ reason: Error) {
        underlay?.stop()
        underlay = nil
        do {
            try session.stop()
            completePending(reason)
        } catch {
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
    case startTimeout
    case invalidState
    case unsupportedProfile

    var errorDescription: String? {
        switch self {
        case .cancelled:
            return "The tunnel was stopped before it finished starting."
        case .noUsableNetwork:
            return "No usable physical network is available."
        case .startTimeout:
            return "The tunnel did not start in time."
        case .invalidState:
            return "The tunnel returned an invalid state."
        case .unsupportedProfile:
            return "The tunnel profile format is not supported."
        }
    }
}
