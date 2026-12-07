// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation
import dnssd

// Resolve only configured first-hop gateways, never a packet's destination.
// A nonzero interface index is mandatory; the default scope can use the tunnel DNS.
enum PhysicalGatewayDNS {
    private static let queue = DispatchQueue(label: "com.tunnly.tun.gateway-dns")
    private static let slots = DispatchSemaphore(value: 16)

    static func resolve(_ host: String, on interfaceIndex: UInt32, ipv4: Bool, ipv6: Bool) -> [String] {
        guard interfaceIndex > 0, let name = unicastName(host),
              slots.wait(timeout: .now()) == .success else { return [] }
        defer { slots.signal() }

        let deadline = DispatchTime.now() + .seconds(2)
        let lookups: [Lookup] = queue.sync {
            var protocols: [DNSServiceProtocol] = []
            if ipv4 { protocols.append(DNSServiceProtocol(kDNSServiceProtocol_IPv4)) }
            if ipv6 { protocols.append(DNSServiceProtocol(kDNSServiceProtocol_IPv6)) }
            return protocols.compactMap { Lookup(name: name, index: interfaceIndex, family: $0) }
        }
        // MoreComing applies to a batch, not to both address families. Wait for
        // each family independently, but never extend the common deadline.
        let completed = lookups.map { $0.done.wait(timeout: deadline) == .success }
        return queue.sync {
            zip(lookups, completed).flatMap { lookup, completed in
                DNSServiceRefDeallocate(lookup.ref)
                return completed ? lookup.addresses : []
            }
        }
    }

    private static func unicastName(_ host: String) -> String? {
        let bare = host.hasSuffix(".") ? String(host.dropLast()) : host
        let labels = bare.split(separator: ".", omittingEmptySubsequences: false)
        guard bare.utf8.count <= 253, labels.count > 1, labels.last?.lowercased() != "local",
              labels.allSatisfy({ label in
                  (1...63).contains(label.utf8.count) && label.first != "-" && label.last != "-" &&
                  label.utf8.allSatisfy { (48...57).contains($0) || (65...90).contains($0) ||
                      (97...122).contains($0) || $0 == 45 }
              }) else { return nil }
        return bare + "."
    }

    private final class Lookup {
        let done = DispatchSemaphore(value: 0)
        private(set) var ref: DNSServiceRef!
        private(set) var addresses: [String] = []
        private var finished = false

        init?(name: String, index: UInt32, family: DNSServiceProtocol) {
            var query: DNSServiceRef?
            let status = DNSServiceGetAddrInfo(&query, 0, index, family, name, { _, flags, _, error, _, address, _, context in
                guard let context else { return }
                Unmanaged<Lookup>.fromOpaque(context).takeUnretainedValue().receive(flags, error, address)
            }, Unmanaged.passUnretained(self).toOpaque())
            guard status == kDNSServiceErr_NoError, let query else { return nil }
            guard DNSServiceSetDispatchQueue(query, PhysicalGatewayDNS.queue) == kDNSServiceErr_NoError else {
                DNSServiceRefDeallocate(query)
                return nil
            }
            ref = query
        }

        func receive(_ flags: DNSServiceFlags, _ error: DNSServiceErrorType, _ address: UnsafePointer<sockaddr>?) {
            guard !finished else { return }
            guard error == kDNSServiceErr_NoError else {
                addresses.removeAll()
                finish()
                return
            }
            if flags & DNSServiceFlags(kDNSServiceFlagsAdd) != 0,
               let address, let ip = Self.numericIP(address), !addresses.contains(ip) {
                addresses.append(ip)
            }
            if flags & DNSServiceFlags(kDNSServiceFlagsMoreComing) == 0 { finish() }
        }

        private func finish() {
            finished = true
            done.signal()
        }

        private static func numericIP(_ address: UnsafePointer<sockaddr>) -> String? {
            let family = Int32(address.pointee.sa_family)
            guard family == AF_INET || family == AF_INET6 else { return nil }
            var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(address, socklen_t(address.pointee.sa_len), &buffer, socklen_t(NI_MAXHOST),
                              nil, 0, NI_NUMERICHOST) == 0 else { return nil }
            let ip = String(cString: buffer)
            return ip.contains("%") ? nil : ip
        }
    }
}
