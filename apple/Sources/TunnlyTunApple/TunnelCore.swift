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

    public var errorDescription: String? {
        switch self {
        case let .bridge(message):
            return message
        case .notRunning:
            return "No tunnel session is running."
        case .alreadyStarted:
            return "A tunnel session is already started."
        }
    }
}

public struct PreparedTunnelProfile {
    fileprivate let value: TTMobileProfile
    public let networkPlanJSON: String

    public func networkPlan() throws -> TunnelNetworkPlan {
        try JSONDecoder().decode(TunnelNetworkPlan.self, from: Data(networkPlanJSON.utf8))
    }
}

public struct TunnelNetworkPlan: Decodable {
    public let addresses: [String]
    public let routes: [String]
    public let dns: [String]
    public let searchDomains: [String]
    public let mtu: Int

    private enum CodingKeys: String, CodingKey {
        case addresses, routes, dns, searchDomains, mtu
    }

    public init(addresses: [String], routes: [String], dns: [String], searchDomains: [String] = [], mtu: Int) {
        self.addresses = addresses
        self.routes = routes
        self.dns = dns
        self.searchDomains = searchDomains
        self.mtu = mtu
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        addresses = try container.decodeIfPresent([String].self, forKey: .addresses) ?? []
        routes = try container.decodeIfPresent([String].self, forKey: .routes) ?? []
        dns = try container.decodeIfPresent([String].self, forKey: .dns) ?? []
        searchDomains = try container.decodeIfPresent([String].self, forKey: .searchDomains) ?? []
        mtu = try container.decodeIfPresent(Int.self, forKey: .mtu) ?? 0
    }
}

public enum TunnelCore {
    public static func prepare(kind: String, raw: String, assets: String = "") throws -> PreparedTunnelProfile {
        var error: NSError?
        guard let profile = TTMobilePrepare(kind, raw, assets, &error) else {
            throw bridgeError(error)
        }
        return PreparedTunnelProfile(value: profile, networkPlanJSON: profile.networkPlanJSON())
    }
}

/// Combines the public Go lifecycle with the platform-owned packet-flow adapter.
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

    public func state() -> String? {
        value?.state()
    }

    public func updateNetwork(epoch: Int64, link: ProviderLink?) throws {
        guard let value else { return }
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

    /// Detaches system delivery first; Go closes the pipe and unblocks its writer.
    public func stop(timeoutMs: Int = 5_000) throws {
        guard let value else { return }
        adapter.detach()
        pipe?.close()
        try value.stop(timeoutMs)
        self.value = nil
        pipe = nil
    }
}

public final class LatencyProbe {
    private let value: TTMobileProbe
    fileprivate init(_ value: TTMobileProbe) { self.value = value }
    public func cancel() { value.cancel() }
    /// Call on a background worker; this waits for the bounded probe.
    public func wait() throws -> Int64 { try value.wait().latencyMs }
}

private func bridgeError(_ error: NSError?) -> Error {
    if let error { return error }
    return TunnelCoreError.bridge("TunCore rejected the requested operation.")
}
