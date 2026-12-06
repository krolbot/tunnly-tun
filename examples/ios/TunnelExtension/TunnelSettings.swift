// SPDX-License-Identifier: Apache-2.0
import Foundation
import Network
import NetworkExtension
import TunnlyTunApple

enum TunnelSettings {
    enum Error: LocalizedError {
        case missingAddress
        case invalidCIDR(String)
        case invalidMTU

        var errorDescription: String? {
            switch self {
            case .missingAddress:
                return "The imported profile has no tunnel address."
            case let .invalidCIDR(value):
                return "Invalid tunnel CIDR: \(value)"
            case .invalidMTU:
                return "The imported profile has no valid MTU."
            }
        }
    }

    static func make(from plan: TunnelNetworkPlan) throws -> NEPacketTunnelNetworkSettings {
        guard plan.mtu > 0 else { throw Error.invalidMTU }
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = NSNumber(value: plan.mtu)

        let addresses = try plan.addresses.map(parse)
        guard !addresses.isEmpty else { throw Error.missingAddress }

        let ipv4Addresses = addresses.compactMap { address -> (String, String)? in
            guard IPv4Address(address.host) != nil else { return nil }
            return (address.host, ipv4Mask(prefix: address.prefix))
        }
        if !ipv4Addresses.isEmpty {
            let ipv4 = NEIPv4Settings(
                addresses: ipv4Addresses.map(\.0),
                subnetMasks: ipv4Addresses.map(\.1)
            )
            ipv4.includedRoutes = try plan.routes.compactMap(ipv4Route)
            settings.ipv4Settings = ipv4
        }

        let ipv6Addresses = addresses.compactMap { address -> (String, NSNumber)? in
            guard IPv6Address(address.host) != nil else { return nil }
            return (address.host, NSNumber(value: address.prefix))
        }
        if !ipv6Addresses.isEmpty {
            let ipv6 = NEIPv6Settings(
                addresses: ipv6Addresses.map(\.0),
                networkPrefixLengths: ipv6Addresses.map(\.1)
            )
            ipv6.includedRoutes = try plan.routes.compactMap(ipv6Route)
            settings.ipv6Settings = ipv6
        }

        if !plan.dns.isEmpty {
            let dns = NEDNSSettings(servers: plan.dns)
            dns.searchDomains = plan.searchDomains
            settings.dnsSettings = dns
        }
        return settings
    }

    private static func ipv4Route(_ route: String) throws -> NEIPv4Route? {
        let cidr = try parse(route)
        guard IPv4Address(cidr.host) != nil else { return nil }
        return NEIPv4Route(destinationAddress: cidr.host, subnetMask: ipv4Mask(prefix: cidr.prefix))
    }

    private static func ipv6Route(_ route: String) throws -> NEIPv6Route? {
        let cidr = try parse(route)
        guard IPv6Address(cidr.host) != nil else { return nil }
        return NEIPv6Route(destinationAddress: cidr.host, networkPrefixLength: NSNumber(value: cidr.prefix))
    }

    private static func parse(_ cidr: String) throws -> (host: String, prefix: Int) {
        let parts = cidr.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let prefix = Int(parts[1]), !parts[0].isEmpty else {
            throw Error.invalidCIDR(cidr)
        }
        let host = String(parts[0])
        let isIPv4 = IPv4Address(host) != nil && (0 ... 32).contains(prefix)
        let isIPv6 = IPv6Address(host) != nil && (0 ... 128).contains(prefix)
        guard isIPv4 || isIPv6 else { throw Error.invalidCIDR(cidr) }
        return (host, prefix)
    }

    private static func ipv4Mask(prefix: Int) -> String {
        let mask: UInt32 = prefix == 0 ? 0 : UInt32.max << (32 - UInt32(prefix))
        return [
            String((mask >> 24) & 0xff),
            String((mask >> 16) & 0xff),
            String((mask >> 8) & 0xff),
            String(mask & 0xff),
        ].joined(separator: ".")
    }
}
