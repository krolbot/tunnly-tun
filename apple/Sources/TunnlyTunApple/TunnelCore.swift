// SPDX-License-Identifier: Apache-2.0
import Foundation
@_implementationOnly import TunCore

private final class NativeLink: NSObject, TTMobileLinkProtocol {
    let link: ProviderLink
    init(_ link: ProviderLink) { self.link = link }
    func protect(_ fd: Int) -> Bool { link.protect(fd) }
    func resolve(_ host: String?) -> String { host.map { link.resolve($0).joined(separator: "\n") } ?? "" }
}

public enum TunnelCoreError: LocalizedError {
    case bridge(String)
    case notRunning
    case alreadyStarted
    case invalidStopTimeout

    public var errorDescription: String? {
        switch self {
        case let .bridge(message):
            return message
        case .notRunning:
            return "No tunnel session is running."
        case .alreadyStarted:
            return "A tunnel session is already started."
        case .invalidStopTimeout:
            return "The stop timeout must be between 1 and 120000 milliseconds."
        }
    }
}

public struct PreparedTunnelProfile {
    fileprivate let value: TTMobileProfile
    public let networkPlan: TunnelNetworkPlan
}

public struct TunnelNetworkPlan: Decodable {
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
        let plan = try JSONDecoder().decode(TunnelNetworkPlan.self, from: Data(profile.networkPlanJSON().utf8))
        return PreparedTunnelProfile(value: profile, networkPlan: plan)
    }
}

public enum TunnelPhase: String, Decodable {
    case starting, running, recovering, offline, stopping, stopped, failed
}

public struct TunnelState: Decodable {
    /// `running` means the engine started, not that a remote endpoint is reachable.
    public let status: TunnelPhase
    public let error: String?
    public let networkEpoch: Int64
    public let engineGeneration: Int64
    public let selectedOutbound: String?
    public let autoStatus: String?
}

/// Keep one session wrapper per packet flow and call it from a serial lifecycle queue.
public final class TunnelSession {
    private let adapter: PacketFlowAdapter
    private var pipe: TTMobilePacketPipe?
    private var value: TTMobileSession?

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
        guard value == nil else { throw TunnelCoreError.alreadyStarted }

        var error: NSError?
        guard let pipe = TTMobileNewPacketPipe(mtu, &error) else {
            throw bridgeError(error)
        }
        guard let session = TTMobileStart(profile.value, pipe, NativeLink(link), &error) else {
            pipe.close()
            throw bridgeError(error)
        }

        self.pipe = pipe
        value = session
        adapter.attach(pipe: pipe)
    }

    public var isStarted: Bool { value != nil }

    public func state() throws -> TunnelState {
        guard let value else { throw TunnelCoreError.notRunning }
        return try JSONDecoder().decode(TunnelState.self, from: Data(value.state().utf8))
    }

    public func updateNetwork(epoch: Int64, link: ProviderLink?) throws {
        guard let value else { throw TunnelCoreError.notRunning }
        try value.updateNetwork(epoch, link: link.map(NativeLink.init))
    }

    public func probe(tag: String, url: String, status: Int = 204, timeoutMs: Int = 3000) throws -> LatencyProbe {
        guard let value else { throw TunnelCoreError.notRunning }
        return LatencyProbe(try value.newProbe(tag, raw: url, status: status, timeoutMs: timeoutMs))
    }

    public func startAuto(balancer: String, url: String, status: Int = 204) throws {
        guard let value else { throw TunnelCoreError.notRunning }
        try value.startAuto(balancer, raw: url, status: status)
    }

    public func stopAuto() throws { try value?.stopAuto() }

    /// Stop from the lifecycle queue, not the main thread. A timeout can be retried.
    public func stop(timeoutMs: Int = 5_000) throws {
        guard (1...120_000).contains(timeoutMs) else { throw TunnelCoreError.invalidStopTimeout }
        guard let value else { return }
        adapter.detach()
        defer { pipe?.close(); pipe = nil }
        try value.stop(timeoutMs)
        self.value = nil
    }
}

public final class LatencyProbe {
    private let value: TTMobileProbe
    fileprivate init(_ value: TTMobileProbe) { self.value = value }
    public func cancel() { value.cancel() }
    /// Call on a background worker; this waits for the bounded probe.
    public func wait() throws -> Int64 { try value.awaitResult().latencyMs }
}

private func bridgeError(_ error: NSError?) -> Error {
    if let error { return error }
    return TunnelCoreError.bridge("TunCore rejected the requested operation.")
}
