// SPDX-License-Identifier: Apache-2.0
import Dispatch

struct GatewayDNSAnswer {
    // nil means the lookup did not complete; [] is a confirmed negative answer.
    let ipv4: [String]?
    let ipv6: [String]?
    let refreshAfter: Int

    var addresses: [String] { (ipv4 ?? []) + (ipv6 ?? []) }
}

/// Snapshot of gateway DNS on a single physical path. The path owner serializes access.
struct GatewayDNSWatch {
    struct Lookup {
        let name: String
        fileprivate let version: UInt64
    }

    private struct Entry {
        var received: UInt64 = 0
        var records = Records()
        var pending: Records?
        var unresolvedByEngine = false
        var due: DispatchTime = .distantFuture
    }

    private struct Records: Equatable {
        var ipv4: Set<String> = []
        var ipv6: Set<String> = []
    }

    private var entries: [String: Entry] = [:]
    private var issued: UInt64 = 0

    mutating func begin(_ name: String) -> Lookup {
        if entries[name] == nil { entries[name] = Entry() }
        issued += 1
        return Lookup(name: name, version: issued)
    }

    func dueNames(at now: DispatchTime, limit: Int) -> [String] {
        entries.filter { $0.value.due <= now }.sorted {
            $0.value.due == $1.value.due ? $0.key < $1.key : $0.value.due < $1.value.due
        }.prefix(limit).map { $0.key }
    }

    enum Update: Equatable { case superseded, unchanged, changed }

    mutating func record(_ answer: GatewayDNSAnswer, for lookup: Lookup, onDemand: Bool, at now: DispatchTime) -> Update {
        guard var entry = entries[lookup.name], entry.received < lookup.version else { return .superseded }
        let next = now + .seconds(answer.refreshAfter)
        defer {
            entry.received = lookup.version
            entries[lookup.name] = entry
        }
        // A timeout does not remove a record; a completed negative answer does.
        let observed = Records(ipv4: answer.ipv4.map { Set($0) } ?? entry.records.ipv4,
                               ipv6: answer.ipv6.map { Set($0) } ?? entry.records.ipv6)
        let reachable = !answer.addresses.isEmpty
        if onDemand {
            if entry.received == 0 { entry.records = observed }
            entry.unresolvedByEngine = !reachable
            entry.due = min(entry.due, next)
            return .unchanged
        }

        entry.due = next
        guard observed != entry.records || (entry.unresolvedByEngine && reachable) else {
            entry.pending = nil
            return .unchanged
        }
        // Require two consistent refreshes so a rotating DNS answer doesn't
        // continually restart the engine between otherwise successful dials.
        guard entry.pending == observed else {
            entry.pending = observed
            entry.due = min(next, now + .seconds(5))
            return .unchanged
        }
        entry.records = observed
        entry.pending = nil
        entry.unresolvedByEngine = false
        return .changed
    }
}
