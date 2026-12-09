// SPDX-License-Identifier: Apache-2.0
import Foundation
import NetworkExtension
import TunnlyTunApple

final class TunnelProvider: NEPacketTunnelProvider {
    private struct PendingStart {
        let id = UUID()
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
    private var diagnostics: SampleDiagnostics?
    private var activeProbe: LatencyProbe?
    private var activePlan: TunnelNetworkPlan?
    private var replacementID: UUID?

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
            self.activeProbe?.cancel()
            self.activeProbe = nil
            self.diagnostics = nil
            self.activePlan = nil
            self.replacementID = nil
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

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        lifecycleQueue.async { [weak self] in
            let reply: (String) -> Void = { completionHandler?(Data($0.utf8)) }
            guard let self, !self.stopping else { return reply(TunnelCoreError.stopped.rawValue) }
            guard let command = ProviderCommand(message: messageData) else {
                return reply(TunnelCoreError.invalidConfiguration.rawValue)
            }
            switch command {
            case .diagnostic(let command): self.runDiagnostic(command, reply: reply)
            case .replace(let configuration): self.replaceRunningProfile(configuration, reply: reply)
            }
        }
    }

    private func replaceRunningProfile(_ configuration: ImportedTunnelConfiguration, reply: @escaping (String) -> Void) {
        do {
            guard pendingStart == nil, replacementID == nil, let activePlan else { throw TunnelCoreError.busy }
            let candidate = try prepare(configuration)
            let replacement = try session.replaceProfile(
                candidate.profile, installedPlan: activePlan, desiredPlan: candidate.plan
            )
            let id = UUID()
            replacementID = id
            DispatchQueue.global().async { [weak self] in
                let result = Result { try Self.awaitReplacement(replacement) }
                guard let self else { return reply(TunnelCoreError.stopped.rawValue) }
                self.lifecycleQueue.async {
                    guard self.replacementID == id else { return reply(TunnelCoreError.stopped.rawValue) }
                    self.replacementID = nil
                    switch result {
                    case .success(let result) where result.outcome == .committed:
                        self.activePlan = candidate.plan
                        self.diagnostics = configuration.diagnostics
                        do {
                            try ImportedTunnelStore.save(configuration)
                            reply("Profile replaced.")
                        } catch {
                            reply("Profile replaced, but the prior imported profile remains saved.")
                        }
                    case .success(let result):
                        let error = result.candidateError ?? result.error
                        reply([result.outcome.rawValue, error?.rawValue].compactMap { $0 }.joined(separator: " · "))
                    case .failure(let error):
                        reply((error as? TunnelCoreError ?? .bridgeFailure).rawValue)
                    }
                }
            }
        } catch {
            reply((error as? TunnelCoreError ?? .bridgeFailure).rawValue)
        }
    }

    private static func awaitReplacement(_ replacement: ProfileReplacement) throws -> ProfileReplacementResult {
        while true {
            do { return try replacement.wait() }
            catch TunnelCoreError.timeout { continue }
        }
    }

    private func runDiagnostic(_ command: DiagnosticCommand, reply: @escaping (String) -> Void) {
        do {
            switch command {
            case .state:
                let state = try session.state()
                let details = [state.error?.rawValue, state.autoStatus].compactMap { $0 }
                let selection = ["Selected: \(state.selectedOutbound ?? "—")"] + details
                reply("\(state.status.rawValue) · network \(state.networkEpoch) · engine \(state.engineGeneration)\n" +
                      selection.joined(separator: " · "))
            case .startAuto:
                guard let diagnostics, let balancer = diagnostics.balancer else { throw TunnelCoreError.invalidConfiguration }
                try session.startAuto(balancer: balancer, url: diagnostics.url, status: diagnostics.expectedStatus ?? 204)
                reply("Automatic selection requested")
            case .stopAuto:
                try session.stopAuto()
                reply("Automatic selection stopped")
            case .cancelProbe:
                guard let activeProbe else { return reply("No measurement in progress") }
                activeProbe.cancel()
                reply("")
            case .probe:
                guard activeProbe == nil else { return reply("Measurement in progress") }
                guard let diagnostics, let tag = diagnostics.tag else { throw TunnelCoreError.invalidConfiguration }
                let probe = try session.probe(tag: tag, url: diagnostics.url,
                                              status: diagnostics.expectedStatus ?? 204, timeoutMs: 10_000)
                activeProbe = probe
                DispatchQueue.global().async { [weak self] in
                    let result: String
                    do { result = "Probe: \(try probe.wait()) ms" }
                    catch { result = "Probe: \((error as? TunnelCoreError ?? .bridgeFailure).rawValue)" }
                    guard let self else { return reply(TunnelCoreError.stopped.rawValue) }
                    self.lifecycleQueue.async {
                        guard self.activeProbe === probe else { return reply(TunnelCoreError.stopped.rawValue) }
                        self.activeProbe = nil
                        reply(result)
                    }
                }
            }
        } catch {
            reply((error as? TunnelCoreError ?? .bridgeFailure).rawValue)
        }
    }

    private func beginStart(_ completion: @escaping (Error?) -> Void) {
        do {
            guard pendingStart == nil, !session.isStarted else { throw TunnelCoreError.busy }
            stopping = false
            let configuration = try ImportedTunnelStore.load()
            let prepared = try prepare(configuration)
            diagnostics = configuration.diagnostics
            let pending = PendingStart(completion: completion)
            pendingStart = pending
            let id = pending.id
            lifecycleQueue.asyncAfter(deadline: .now() + .seconds(15)) { [weak self] in
                guard let self, self.pendingStart?.id == id else { return }
                let state = try? self.session.state()
                if state?.status == .offline {
                    self.failStart(ProviderError.noUsableNetwork)
                } else if state?.error == .underlayFailed {
                    self.failStart(TunnelCoreError.underlayFailed)
                } else {
                    self.failStart(ProviderError.startTimeout)
                }
            }

            setTunnelNetworkSettings(prepared.settings) { [weak self] error in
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
                    do {
                        try self.session.start(profile: prepared.profile, mtu: prepared.mtu, link: nil)
                        self.activePlan = prepared.plan
                    } catch {
                        self.failStart(error)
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
                    self.checkStartup(id)
                }
            }
        } catch {
            completion(error)
        }
    }

    private func networkDidChange(epoch: Int64, link: ProviderLink?) {
        guard !stopping, session.isStarted else { return }
        do {
            try session.updateNetwork(epoch: epoch, link: link)
        } catch {
            if pendingStart != nil {
                failStart(error)
            } else {
                cancelTunnelWithError(error)
            }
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
        // A newer network or DNS observation can still recover an underlay
        // failure within the existing startup deadline.
        case .failed where state.error != .underlayFailed:
            failStart(state.error ?? TunnelCoreError.engineStartFailed)
        default:
            lifecycleQueue.asyncAfter(deadline: .now() + .milliseconds(50)) { [weak self] in
                self?.checkStartup(id)
            }
        }
    }

    private func failStart(_ reason: Error) {
        underlay?.stop()
        underlay = nil
        activePlan = nil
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
        if error != nil { diagnostics = nil }
        pendingStart.completion(error)
    }

    private func prepare(_ configuration: ImportedTunnelConfiguration) throws
        -> (profile: PreparedTunnelProfile, plan: TunnelNetworkPlan, settings: NEPacketTunnelNetworkSettings, mtu: Int) {
        guard let kind = TunnelProfileKind(rawValue: configuration.kind) else {
            throw ProviderError.unsupportedProfile
        }
        let profile = try TunnelCore.prepare(kind: kind, raw: configuration.raw, assets: configuration.assets ?? "")
        let requestedPlan: TunnelNetworkPlan
        if kind == .xray, let hostPlan = configuration.interfacePlan {
            requestedPlan = TunnelNetworkPlan(
                addresses: hostPlan.addresses, routes: hostPlan.routes, dns: hostPlan.dns,
                searchDomains: hostPlan.searchDomains ?? [], mtu: hostPlan.mtu
            )
        } else {
            requestedPlan = profile.networkPlan
        }
        let (settings, mtu) = try TunnelSettings.make(
            from: requestedPlan, defaultMTU: kind == .amneziaWG ? 1280 : nil
        )
        let effectivePlan = TunnelNetworkPlan(
            addresses: requestedPlan.addresses, routes: requestedPlan.routes, dns: requestedPlan.dns,
            searchDomains: requestedPlan.searchDomains, mtu: mtu
        )
        return (profile, effectivePlan, settings, mtu)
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
