// SPDX-License-Identifier: Apache-2.0
import Foundation

/// Link for sockets opened inside an NEPacketTunnelProvider, with caller-owned DNS policy.
public struct ProviderLink {
    private let protector: (Int) -> Bool
    private let resolver: (String) -> [String]

    public init(
        protect: @escaping (Int) -> Bool,
        resolve: @escaping (String) -> [String]
    ) {
        protector = protect
        resolver = resolve
    }

    func protect(_ fd: Int) -> Bool { protector(fd) }
    func resolve(_ host: String) -> [String] { resolver(host) }
}
