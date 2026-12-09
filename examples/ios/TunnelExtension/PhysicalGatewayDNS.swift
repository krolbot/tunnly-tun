// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation
import dnssd

// Resolve only configured first-hop gateways, never a packet's destination.
// A nonzero interface index is mandatory; the default scope can use the tunnel DNS.
enum PhysicalGatewayDNS {
    private static let queue = DispatchQueue(label: "com.tunnly.tun.gateway-dns")
    private static let slots = DispatchSemaphore(value: 16)

    static func resolve(_ name: String, on interfaceIndex: UInt32, ipv4: Bool, ipv6: Bool) -> GatewayDNSAnswer {
        guard interfaceIndex > 0, slots.wait(timeout: .now()) == .success else {
            return GatewayDNSAnswer(ipv4: nil, ipv6: nil, refreshAfter: 5)
        }
        defer { slots.signal() }

        let deadline = DispatchTime.now() + .seconds(2)
        let (lookup4, lookup6): (Lookup?, Lookup?) = queue.sync {
            (ipv4 ? Lookup(name: name, index: interfaceIndex, family: DNSServiceProtocol(kDNSServiceProtocol_IPv4)) : nil,
             ipv6 ? Lookup(name: name, index: interfaceIndex, family: DNSServiceProtocol(kDNSServiceProtocol_IPv6)) : nil)
        }
        // MoreComing applies to a batch, not to both address families. Wait for
        // each family independently, but never extend the common deadline.
        let completed4 = lookup4?.done.wait(timeout: deadline) == .success
        let completed6 = lookup6?.done.wait(timeout: deadline) == .success
        return queue.sync {
            lookup4?.close()
            lookup6?.close()
            let addresses4 = completed4 ? lookup4?.answer : nil
            let addresses6 = completed6 ? lookup6?.answer : nil
            let refreshAfter = [ipv4 ? (completed4 ? lookup4?.ttl ?? 5 : 5) : 60,
                                ipv6 ? (completed6 ? lookup6?.ttl ?? 5 : 5) : 60].min() ?? 60
            return GatewayDNSAnswer(ipv4: addresses4, ipv6: addresses6, refreshAfter: refreshAfter)
        }
    }

    static func unicastName(_ host: String) -> String? {
        let bare = host.hasSuffix(".") ? String(host.dropLast()) : host
        let labels = bare.split(separator: ".", omittingEmptySubsequences: false)
        guard bare.utf8.count <= 253, labels.count > 1, labels.last?.lowercased() != "local",
              labels.allSatisfy({ label in
                  (1...63).contains(label.utf8.count) && label.first != "-" && label.last != "-" &&
                  label.utf8.allSatisfy { (48...57).contains($0) || (65...90).contains($0) ||
                      (97...122).contains($0) || $0 == 45 }
              }) else { return nil }
        return bare.lowercased() + "."
    }

    private final class Lookup {
        let done = DispatchSemaphore(value: 0)
        private var ref: DNSServiceRef?
        private var addresses: [String] = []
        private(set) var answer: [String]?
        private(set) var ttl = 60
        private var finished = false

        init?(name: String, index: UInt32, family: DNSServiceProtocol) {
            // A callback cannot run until the ref is scheduled on our serial queue.
            var query: DNSServiceRef?
            let status = DNSServiceGetAddrInfo(&query, 0, index, family, name, { _, flags, _, error, _, address, ttl, context in
                guard let context else { return }
                Unmanaged<Lookup>.fromOpaque(context).takeUnretainedValue().receive(flags, error, address, ttl)
            }, Unmanaged.passUnretained(self).toOpaque())
            guard status == kDNSServiceErr_NoError, let query else { return nil }
            guard DNSServiceSetDispatchQueue(query, PhysicalGatewayDNS.queue) == kDNSServiceErr_NoError else {
                DNSServiceRefDeallocate(query)
                return nil
            }
            ref = query
        }

        func close() {
            if let ref { DNSServiceRefDeallocate(ref) }
            ref = nil
        }

        func receive(_ flags: DNSServiceFlags, _ error: DNSServiceErrorType,
                     _ address: UnsafePointer<sockaddr>?, _ ttl: UInt32) {
            guard !finished else { return }
            guard error == kDNSServiceErr_NoError else {
                self.ttl = 5
                if error == kDNSServiceErr_NoSuchRecord || error == kDNSServiceErr_NoSuchName { answer = [] }
                finish()
                return
            }

            if let address, let ip = Self.numericIP(address) {
                if flags & DNSServiceFlags(kDNSServiceFlagsAdd) != 0 {
                    if !addresses.contains(ip) { addresses.append(ip) }
                    self.ttl = min(self.ttl, max(5, Int(ttl)))
                } else {
                    addresses.removeAll { $0 == ip }
                }
            }
            if flags & DNSServiceFlags(kDNSServiceFlagsMoreComing) == 0 {
                answer = addresses
                if addresses.isEmpty { self.ttl = 5 }
                finish()
            }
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
