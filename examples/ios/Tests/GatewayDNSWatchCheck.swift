// SPDX-License-Identifier: Apache-2.0
import Dispatch

@main
struct GatewayDNSWatchCheck {
    static func main() {
        let t = DispatchTime(uptimeNanoseconds: 1)
        let name = "gateway.example."
        let a = GatewayDNSAnswer(ipv4: ["192.0.2.1", "192.0.2.2"], ipv6: ["2001:db8::1"], refreshAfter: 30)
        let b = GatewayDNSAnswer(ipv4: ["192.0.2.3"], ipv6: nil, refreshAfter: 5)
        let noResponse = GatewayDNSAnswer(ipv4: nil, ipv6: nil, refreshAfter: 5)
        let removed = GatewayDNSAnswer(ipv4: [], ipv6: [], refreshAfter: 5)
        var watch = GatewayDNSWatch()

        func observe(_ answer: GatewayDNSAnswer, at now: DispatchTime, onDemand: Bool = false) -> GatewayDNSWatch.Update {
            let query = watch.begin(name)
            return watch.record(answer, for: query, onDemand: onDemand, at: now)
        }

        precondition(observe(a, at: t, onDemand: true) == .unchanged)
        precondition(watch.dueNames(at: t + .seconds(29), limit: 4).isEmpty)
        precondition(watch.dueNames(at: t + .seconds(30), limit: 4) == [name])
        let reordered = GatewayDNSAnswer(ipv4: ["192.0.2.2", "192.0.2.1"], ipv6: nil, refreshAfter: 30)
        precondition(observe(reordered, at: t + .seconds(30)) == .unchanged)
        precondition(observe(b, at: t + .seconds(60)) == .unchanged)
        precondition(observe(a, at: t + .seconds(65)) == .unchanged)
        precondition(observe(b, at: t + .seconds(95)) == .unchanged)
        precondition(observe(b, at: t + .seconds(100)) == .changed)
        precondition(observe(noResponse, at: t + .seconds(105)) == .unchanged)
        precondition(observe(noResponse, at: t + .seconds(110)) == .unchanged)
        precondition(observe(removed, at: t + .seconds(115)) == .unchanged)
        precondition(observe(removed, at: t + .seconds(120)) == .changed)
        precondition(observe(b, at: t + .seconds(125)) == .unchanged)
        precondition(observe(b, at: t + .seconds(130)) == .changed)
        precondition(observe(b, at: t + .seconds(135)) == .unchanged)

        watch = GatewayDNSWatch()
        precondition(observe(noResponse, at: t, onDemand: true) == .unchanged)
        precondition(watch.dueNames(at: t + .seconds(5), limit: 4) == [name])
        let older = watch.begin(name)
        precondition(observe(b, at: t + .seconds(5)) == .unchanged)
        precondition(watch.record(removed, for: older, onDemand: false, at: t + .seconds(6)) == .superseded)
        precondition(observe(b, at: t + .seconds(10)) == .changed)

        watch = GatewayDNSWatch()
        let names = (1...6).map { "edge\($0).example." }
        for host in names {
            let query = watch.begin(host)
            precondition(watch.record(noResponse, for: query, onDemand: true, at: t) == .unchanged)
        }
        let due = watch.dueNames(at: t + .seconds(5), limit: 4)
        precondition(due == Array(names.prefix(4)))
        for host in due {
            let query = watch.begin(host)
            precondition(watch.record(noResponse, for: query, onDemand: false, at: t + .seconds(5)) == .unchanged)
        }
        precondition(watch.dueNames(at: t + .seconds(5), limit: 4) == Array(names.suffix(2)))
        print("Gateway DNS watch checks passed")
    }
}
