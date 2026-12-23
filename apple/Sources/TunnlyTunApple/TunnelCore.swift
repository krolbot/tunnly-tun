// SPDX-License-Identifier: Apache-2.0
import Foundation
@_implementationOnly import TunCore

private final class NativeLink: NSObject, TTMobileLinkProtocol {
    let link: ProviderLink
    init(_ link: ProviderLink) { self.link = link }
    func protect(_ fd: Int) -> Bool { link.protect(fd) }
    func resolve(_ host: String?) -> String { host.map { link.resolve($0).joined(separator: "\n") } ?? "" }
}

public enum TunnelCoreError: String, LocalizedError, Decodable {
    case invalidConfiguration = "CONFIG_INVALID"
    case engineStartFailed = "ENGINE_START_FAILED"
    case packetIOFailed = "PACKET_IO_FAILED"
    case unsupported = "UNSUPPORTED"
    case underlayFailed = "UNDERLAY_FAILED"
    case busy = "BUSY"
    case stopped = "STOPPED"
    case stopUnconfirmed = "STOP_UNCONFIRMED"
    case networkUnavailable = "NETWORK_UNAVAILABLE"
    case timeout = "TIMEOUT"
    case cancelled = "CANCELLED"
    case probeFailed = "PROBE_FAILED"
    case noAvailableCandidate = "NO_AVAILABLE_CANDIDATE"
    case networkPlanChangeRequired = "NETWORK_PLAN_CHANGE_REQUIRED"
    case bridgeFailure = "BRIDGE_FAILURE"

    public var errorDescription: String? { rawValue }
}

public struct PreparedTunnelProfile {
    fileprivate let value: TTMobileProfile
    public let networkPlan: TunnelNetworkPlan
}

public struct TunnelNetworkPlan: Codable {
    public let addresses: [String]
    public let routes: [String]
    public let dns: [String]
    public let searchDomains: [String]
    public let mtu: Int


    public init(addresses: [String], routes: [String], dns: [String], searchDomains: [String] = [], mtu: Int) {
        self.addresses = addresses
        self.routes = routes
        self.dns = dns
        self.searchDomains = searchDomains
        self.mtu = mtu
    }


}

public enum TunnelProfileKind: String {
    case xray
    case amneziaWG = "awg"
}

public enum TunnelCore {
    public static func prepare(kind: TunnelProfileKind, raw: String, assets: String = "") throws -> PreparedTunnelProfile {
        var error: NSError?
        guard let profile = TTMobilePrepare(kind.rawValue, raw, assets, &error) else {
            throw bridgeError(error)
        }
        let plan = try nativeCall { try JSONDecoder().decode(TunnelNetworkPlan.self, from: Data(profile.networkPlanJSON().utf8)) }
        return PreparedTunnelProfile(value: profile, networkPlan: plan)
    }

    /// Pass an outbound tag for Xray or a numeric destination IP for AmneziaWG. Uses no packet tunnel.
    public static func probeOffline(
        _ profile: PreparedTunnelProfile, link: ProviderLink, url: String,
        outboundTag: String = "", destinationIP: String = "", status: Int = 204, timeoutMs: Int = 5000
    ) throws -> LatencyProbe {
        var error: NSError?
        guard let probe = TTMobileNewOfflineProbe(
            profile.value, NativeLink(link), outboundTag, url, destinationIP, status, timeoutMs, &error
        ) else { throw bridgeError(error) }
        return LatencyProbe(probe)
    }

    /// Measures one HTTPS request using the prepared Xray profile's rules, without a VPN.
    public static func probeOfflineRoute(
        _ profile: PreparedTunnelProfile, link: ProviderLink, url: String,
        status: Int = 204, timeoutMs: Int = 5000
    ) throws -> LatencyProbe {
        var error: NSError?
        guard let probe = TTMobileNewOfflineRouteProbe(
            profile.value, NativeLink(link), url, status, timeoutMs, &error
        ) else { throw bridgeError(error) }
        return LatencyProbe(probe)
    }
}

public enum TunnelPhase: String, Decodable {
    case starting, running, recovering, offline, stopping, stopped, failed
}

/// Core packet boundary counts, not confirmation of delivery to a remote endpoint.
public struct TunnelTraffic: Decodable {
    public let fromTunPackets: Int64
    public let fromTunBytes: Int64
    public let toTunPackets: Int64
    public let toTunBytes: Int64
    public let queueDrops: Int64
}

public struct TunnelState: Decodable {
    /// `running` means the engine started, not that a remote endpoint is reachable.
    public let status: TunnelPhase
    public let error: TunnelCoreError?
    public let networkEpoch: Int64
    public let engineGeneration: Int64
    public let selectedOutbound: String?
    public let autoStatus: String?
    public let replacingProfile: Bool
    public let traffic: TunnelTraffic
}

public struct TunnelAutoResult {
    public let outcome: String
    public let selectedOutbound: String?
    public let networkEpoch: Int64
    public let engineGeneration: Int64
    public let selectionGeneration: Int64
    public let pinReleased: Bool
}

/// Keep one session wrapper per packet flow and call it from a serial lifecycle queue.
public final class TunnelSession {
    private let adapter: PacketFlowAdapter
    private var pipe: TTMobilePacketPipe?
    private var value: TTMobileSession?
    /// Local diagnostics for the most recently started session, including after stop.
    public private(set) var diagnostics: TunnelDiagnostics?

    public init(
        packetFlow: TunnelPacketFlow,
        failureQueue: DispatchQueue = .main,
        onPacketFlowFailure: @escaping (PacketFlowError) -> Void
    ) {
        adapter = PacketFlowAdapter(
            packetFlow: packetFlow,
            failureQueue: failureQueue,
            onFailure: onPacketFlowFailure
        )
    }

    public func start(profile: PreparedTunnelProfile, mtu: Int, link: ProviderLink) throws {
        try start(profile: profile, mtu: mtu, link: Optional(link))
    }

    /// Pass nil to start offline and wait for an update to the physical network.
    public func start(profile: PreparedTunnelProfile, mtu: Int, link: ProviderLink?) throws {
        guard value == nil else { throw TunnelCoreError.busy }

        var error: NSError?
        guard let pipe = TTMobileNewPacketPipe(mtu, &error) else {
            throw bridgeError(error)
        }
        guard let session = TTMobileStart(profile.value, pipe, link.map(NativeLink.init), &error) else {
            pipe.close()
            throw bridgeError(error)
        }
        guard let diagnostics = session.diagnostics() else {
            pipe.close()
            try nativeCall { try session.stop(5_000) }
            throw TunnelCoreError.bridgeFailure
        }

        self.pipe = pipe
        self.diagnostics = TunnelDiagnostics(diagnostics)
        value = session
        adapter.attach(pipe: pipe)
    }

    public var isStarted: Bool { value != nil }

    public func state() throws -> TunnelState {
        guard let value else { throw TunnelCoreError.stopped }
        return try nativeCall { try JSONDecoder().decode(TunnelState.self, from: Data(value.state().utf8)) }
    }

    /// Changes engines on the current TUN. Pass the exact installed and proposed settings.
    public func replaceProfile(
        _ profile: PreparedTunnelProfile, installedPlan: TunnelNetworkPlan, desiredPlan: TunnelNetworkPlan
    ) throws -> ProfileReplacement {
        guard let value else { throw TunnelCoreError.stopped }
        return try nativeCall {
            let encoder = JSONEncoder()
            let installed = String(decoding: try encoder.encode(installedPlan), as: UTF8.self)
            let desired = String(decoding: try encoder.encode(desiredPlan), as: UTF8.self)
            return ProfileReplacement(try value.replace(profile.value, installed: installed, desired: desired))
        }
    }

    public func updateNetwork(epoch: Int64, link: ProviderLink?) throws {
        guard let value else { throw TunnelCoreError.stopped }
        try nativeCall { try value.updateNetwork(epoch, link: link.map(NativeLink.init)) }
    }

    public func probe(tag: String, url: String, status: Int = 204, timeoutMs: Int = 3000) throws -> LatencyProbe {
        guard let value else { throw TunnelCoreError.stopped }
        return try nativeCall { LatencyProbe(try value.newProbe(tag, raw: url, status: status, timeoutMs: timeoutMs)) }
    }

    public func startAuto(balancer: String, url: String, status: Int = 204) throws {
        guard let value else { throw TunnelCoreError.stopped }
        try nativeCall { try value.startAuto(balancer, raw: url, status: status) }
    }

    public func stopAuto() throws { try nativeCall { try value?.stopAuto() } }

    /// Pass the SDK window already allocated from the host's monotonic deadline; call off the lifecycle queue.
    public func signalAuto(epoch: Int64, remainingMs: Int) throws -> TunnelAutoResult {
        guard let value else { throw TunnelCoreError.stopped }
        return try nativeCall {
            let result = try value.signalAuto(epoch, remainingMs: remainingMs)
            return TunnelAutoResult(
                outcome: result.outcome, selectedOutbound: result.selectedOutbound.isEmpty ? nil : result.selectedOutbound,
                networkEpoch: result.networkEpoch, engineGeneration: result.engineGeneration,
                selectionGeneration: result.selectionGeneration, pinReleased: result.pinReleased
            )
        }
    }

    /// One bounded retry after an address-level 204 did not restore the system TUN; pass a fresh allocated window.
    public func signalAutoTunFailed(selection: TunnelAutoResult, remainingMs: Int) throws -> TunnelAutoResult {
        guard let value else { throw TunnelCoreError.stopped }
        return try nativeCall {
            let result = try value.signalAutoTunFailed(
                selection.networkEpoch, engineGeneration: selection.engineGeneration,
                selectionGeneration: selection.selectionGeneration, remainingMs: remainingMs
            )
            return TunnelAutoResult(
                outcome: result.outcome, selectedOutbound: result.selectedOutbound.isEmpty ? nil : result.selectedOutbound,
                networkEpoch: result.networkEpoch, engineGeneration: result.engineGeneration,
                selectionGeneration: result.selectionGeneration, pinReleased: result.pinReleased
            )
        }
    }

    public func stopAutoForSelection(epoch: Int64, generation: Int64, selectionGeneration: Int64) throws {
        guard let value else { throw TunnelCoreError.stopped }
        try nativeCall { try value.stopAuto(forSelection: epoch, generation: generation, selectionGeneration: selectionGeneration) }
    }

    /// Pins an outbound in the expected generation, or clears the pin with an empty tag.
    public func setBalancerOverride(balancer: String, outboundTag: String, expectedGeneration: Int64) throws {
        guard let value else { throw TunnelCoreError.stopped }
        try nativeCall { try value.setBalancerOverride(balancer, outboundTag: outboundTag, expectedGeneration: expectedGeneration) }
    }

    /// Stop from the lifecycle queue, not the main thread. A timeout can be retried.
    public func stop(timeoutMs: Int = 5_000) throws {
        guard (1...120_000).contains(timeoutMs) else { throw TunnelCoreError.invalidConfiguration }
        guard let value else { return }
        adapter.detach()
        defer { pipe?.close(); pipe = nil }
        try nativeCall { try value.stop(timeoutMs) }
        self.value = nil
    }
}

public enum ProfileReplacementOutcome: String {
    case committed, rolledBack, rollbackFailed, cancelled, stopUnconfirmed
}

public struct ProfileReplacementResult {
    public let outcome: ProfileReplacementOutcome
    public let candidateError: TunnelCoreError?
    public let error: TunnelCoreError?
    public let networkEpoch: Int64
    public let engineGeneration: Int64
}

public final class ProfileReplacement {
    private let value: TTMobileReplacement
    fileprivate init(_ value: TTMobileReplacement) { self.value = value }

    /// Call off the main and lifecycle queues. A timeout ends this wait, not the operation.
    public func wait(timeoutMs: Int = 5_000) throws -> ProfileReplacementResult {
        try nativeCall {
            let result = try value.awaitResult(timeoutMs)
            guard let outcome = ProfileReplacementOutcome(rawValue: result.outcome) else { throw TunnelCoreError.bridgeFailure }
            return ProfileReplacementResult(
                outcome: outcome,
                candidateError: replacementError(result.candidateError),
                error: replacementError(result.errorCode),
                networkEpoch: result.networkEpoch,
                engineGeneration: result.engineGeneration
            )
        }
    }
}

public final class LatencyProbe {
    private let value: TTMobileProbe
    fileprivate init(_ value: TTMobileProbe) { self.value = value }
    public func cancel() { value.cancel() }
    /// Call on a background worker; this waits for the bounded probe.
    public func wait() throws -> Int64 { try nativeCall { try value.awaitResult().latencyMs } }
}

public enum DiagnosticLogLevel: String {
    case off, error, warning, info, debug
}

public final class TunnelDiagnostics {
    private let value: TTMobileDiagnostics
    fileprivate init(_ value: TTMobileDiagnostics) { self.value = value }

    public func setLogLevel(_ level: DiagnosticLogLevel) throws {
        try nativeCall { try value.setLogLevel(level.rawValue) }
    }

    /// Zero disables the corresponding capture. Capture is scoped to the current engine.
    public func configureCapture(maxFlows: Int = 0, maxPackets: Int = 0, snapLength: Int = 0) throws {
        try nativeCall { try value.configureCapture(maxFlows, maxPackets: maxPackets, snapLength: snapLength) }
    }

    /// Both JSON views may contain sensitive local observations.
    public func snapshotJSON() -> String { value.snapshotJSON() }
    public func readEventsJSON(after: Int64 = 0, limit: Int = 128) throws -> String {
        var error: NSError?
        let events = value.readEventsJSON(after, limit: limit, error: &error)
        if let error { throw bridgeError(error) }
        return events
    }

    public func closeFlow(generation: Int64, id: Int64) -> Bool { value.closeFlow(generation, id_: id) }

    /// Returns a complete PCAPNG section, or empty data if nothing is pending.
    public func drainPCAPNG(generation: Int64, maxPackets: Int = 256) throws -> Data {
        try nativeCall { try value.drainPCAPNG(generation, maxPackets: maxPackets).data ?? Data() }
    }
}

private func replacementError(_ code: String) -> TunnelCoreError? {
    code.isEmpty ? nil : (TunnelCoreError(rawValue: code) ?? .bridgeFailure)
}

private func bridgeError(_ error: NSError?) -> TunnelCoreError {
    error.flatMap { TunnelCoreError(rawValue: $0.localizedDescription) } ?? .bridgeFailure
}

private func nativeCall<T>(_ operation: () throws -> T) throws -> T {
    do { return try operation() }
    catch { throw bridgeError(error as NSError) }
}
