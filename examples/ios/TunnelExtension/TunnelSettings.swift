// SPDX-License-Identifier: Apache-2.0
import Foundation
import Network
import NetworkExtension
import TunnlyTunApple

enum TunnelSettings {
    enum Error: LocalizedError {
        case missingAddress
        case invalidCIDR
        case invalidRouteFamily
        case invalidDNS
        case invalidMTU

        var errorDescription: String? {
            switch self {
            case .missingAddress:
                return "The imported profile has no tunnel address."
            case .invalidCIDR:
                return "The profile contains an invalid tunnel address or route."
            case .invalidRouteFamily:
                return "A tunnel route has no interface address in its IP family."
            case .invalidDNS:
                return "A DNS server is not an IP address in a configured family."
            case .invalidMTU:
                return "The imported profile has no valid MTU."
            }
        }
    }

    static func make(from plan: TunnelNetworkPlan, defaultMTU: Int? = nil) throws
        -> (settings: NEPacketTunnelNetworkSettings, mtu: Int) {
        let addresses = try plan.addresses.map(parse)
        guard !addresses.isEmpty else { throw Error.missingAddress }
        let routes = try plan.routes.map(parse)
        let families = Set(addresses.map(\.bits))
        guard !routes.isEmpty, routes.allSatisfy({ families.contains($0.bits) }) else {
            throw Error.invalidRouteFamily
        }
        guard plan.dns.allSatisfy({ family(of: $0).map(families.contains) == true }) else {
            throw Error.invalidDNS
        }

        let mtu = plan.mtu == 0 ? (defaultMTU ?? 0) : plan.mtu
        let minimum = families.contains(128) ? 1280 : 576
        guard (minimum ... 65535).contains(mtu) else { throw Error.invalidMTU }
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = NSNumber(value: mtu)

        let ipv4Addresses = addresses.filter { $0.bits == 32 }
        if !ipv4Addresses.isEmpty {
            let ipv4 = NEIPv4Settings(
                addresses: ipv4Addresses.map(\.host),
                subnetMasks: ipv4Addresses.map { ipv4Mask(prefix: $0.prefix) }
            )
            ipv4.includedRoutes = routes.filter { $0.bits == 32 }.map {
                NEIPv4Route(destinationAddress: $0.host, subnetMask: ipv4Mask(prefix: $0.prefix))
            }
            settings.ipv4Settings = ipv4
        }

        let ipv6Addresses = addresses.filter { $0.bits == 128 }
        if !ipv6Addresses.isEmpty {
            let ipv6 = NEIPv6Settings(
                addresses: ipv6Addresses.map(\.host),
                networkPrefixLengths: ipv6Addresses.map { NSNumber(value: $0.prefix) }
            )
            ipv6.includedRoutes = routes.filter { $0.bits == 128 }.map {
                NEIPv6Route(destinationAddress: $0.host, networkPrefixLength: NSNumber(value: $0.prefix))
            }
            settings.ipv6Settings = ipv6
        }

        if !plan.dns.isEmpty {
            let dns = NEDNSSettings(servers: plan.dns)
            dns.searchDomains = plan.searchDomains
            settings.dnsSettings = dns
        }
        return (settings, mtu)
    }

    private struct CIDR {
        let host: String
        let prefix: Int
        let bits: Int
    }

    private static func family(of host: String) -> Int? {
        if IPv4Address(host) != nil { return 32 }
        if IPv6Address(host) != nil { return 128 }
        return nil
    }

    private static func parse(_ cidr: String) throws -> CIDR {
        let parts = cidr.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let prefix = Int(parts[1]), !parts[0].isEmpty else {
            throw Error.invalidCIDR
        }
        let host = String(parts[0])
        guard let bits = family(of: host), (0 ... bits).contains(prefix) else { throw Error.invalidCIDR }
        return CIDR(host: host, prefix: prefix, bits: bits)
    }

    private static func ipv4Mask(prefix: Int) -> String {
        let mask: UInt32 = prefix == 0 ? 0 : UInt32.max << (32 - UInt32(prefix))
        return [
            String((mask >> 24) & 0xff),
            String((mask >> 16) & 0xff),
            String((mask >> 8) & 0xff),
            String(mask & 0xff)
        ].joined(separator: ".")
    }
}
