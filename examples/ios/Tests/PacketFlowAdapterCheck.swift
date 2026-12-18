// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation
import TunCore

private final class DelayedPacketFlow: TunnelPacketFlow {
    private let condition = NSCondition()
    private var reads: [([Data], [NSNumber]) -> Void] = []
    private var outstandingReads = 0
    private var maximumOutstandingReads = 0
    private var writes: [([Data], [NSNumber])] = []

    func readPackets(completionHandler: @escaping ([Data], [NSNumber]) -> Void) {
        condition.lock()
        outstandingReads += 1
        maximumOutstandingReads = max(maximumOutstandingReads, outstandingReads)
        reads.append(completionHandler)
        condition.broadcast()
        condition.unlock()
    }

    func writePackets(_ packets: [Data], withProtocols protocols: [NSNumber]) -> Bool {
        condition.lock()
        writes.append((packets, protocols))
        condition.broadcast()
        condition.unlock()
        return false
    }

    func completeNext(_ packets: [Data], _ families: [NSNumber]) {
        condition.lock()
        precondition(!reads.isEmpty, "no pending packet-flow read")
        let completion = reads.removeFirst()
        outstandingReads -= 1
        condition.broadcast()
        condition.unlock()
        completion(packets, families)
    }

    func waitForReadCount(_ count: Int, timeout: TimeInterval = 1) -> Bool {
        condition.lock()
        defer { condition.unlock() }
        while reads.count < count {
            guard condition.wait(until: Date().addingTimeInterval(timeout)) else { return false }
        }
        return true
    }

    func readCount() -> Int {
        condition.lock()
        defer { condition.unlock() }
        return reads.count
    }

    func maxOutstandingReads() -> Int {
        condition.lock()
        defer { condition.unlock() }
        return maximumOutstandingReads
    }

    func output() -> [([Data], [NSNumber])] {
        condition.lock()
        defer { condition.unlock() }
        return writes
    }

    func waitForOutputCount(_ count: Int, timeout: TimeInterval = 1) -> Bool {
        condition.lock()
        defer { condition.unlock() }
        while writes.count < count {
            guard condition.wait(until: Date().addingTimeInterval(timeout)) else { return false }
        }
        return true
    }
}

private final class FailureRecorder {
    private let condition = NSCondition()
    private var errors: [PacketFlowError] = []

    func record(_ error: PacketFlowError) {
        condition.lock()
        errors.append(error)
        condition.broadcast()
        condition.unlock()
    }

    func waitFor(_ error: PacketFlowError, timeout: TimeInterval = 1) -> Bool {
        condition.lock()
        defer { condition.unlock() }
        while !errors.contains(where: { $0.errorDescription == error.errorDescription }) {
            guard condition.wait(until: Date().addingTimeInterval(timeout)) else { return false }
        }
        return true
    }
}

@main
struct PacketFlowAdapterCheck {
    static func main() {
        let flow = DelayedPacketFlow()
        let failures = FailureRecorder()
        let adapter = PacketFlowAdapter(packetFlow: flow, failureQueue: .global()) { failures.record($0) }
        let oldPipe = TTMobilePacketPipe()

        adapter.attach(pipe: oldPipe)
        oldPipe.testOpen()
        precondition(flow.waitForReadCount(1), "first read was not requested")

        // The old callback remains pending while its engine queue is already closed.
        adapter.detach()
        oldPipe.close()

        let newPipe = TTMobilePacketPipe()
        adapter.attach(pipe: newPipe)
        newPipe.testOpen()
        precondition(newPipe.testWaitForReceive(timeout: 1), "replacement recipient was not installed")
        precondition(flow.readCount() == 1, "restart issued a concurrent packet-flow read")
        precondition(flow.maxOutstandingReads() == 1, "more than one read was outstanding")

        let oldPacket = Data([0x45, 0x00])
        flow.completeNext([oldPacket], [NSNumber(value: AF_INET)])
        precondition(flow.waitForReadCount(1), "late callback did not re-arm the current read")
        precondition(oldPipe.testSubmitAttempts() == 0, "stale packet reached the closed engine queue")
        precondition(newPipe.testSubmitAttempts() == 0, "stale packet reached the current engine queue")

        let newPacket = Data([0x60, 0x00])
        flow.completeNext([newPacket], [NSNumber(value: AF_INET6)])
        precondition(newPipe.testWaitForSubmitted(newPacket, timeout: 1), "current packet was not delivered")

        let outputPacket = Data([0x45, 0x00])
        newPipe.testQueueOutput(outputPacket)
        precondition(flow.waitForOutputCount(1), "engine output was not written to packet flow")
        let output = flow.output()[0]
        precondition(output.0 == [outputPacket] && output.1 == [NSNumber(value: AF_INET)], "output IP family was wrong")
        precondition(failures.waitFor(.writeRejected), "writePackets(false) was reported as success")
        precondition(newPipe.testIsClosed(), "writePackets(false) left the engine queue open")
        checkPendingReadReleasesStoppedPipe()
    }

    private static func checkPendingReadReleasesStoppedPipe() {
        let flow = DelayedPacketFlow()
        let adapter = PacketFlowAdapter(packetFlow: flow) { _ in }
        weak var stoppedPipe: TTMobilePacketPipe?
        autoreleasepool {
            let pipe = TTMobilePacketPipe()
            stoppedPipe = pipe
            adapter.attach(pipe: pipe)
            pipe.testOpen()
            precondition(flow.waitForReadCount(1), "first read was not requested")
            adapter.detach()
            pipe.close()
        }
        let deadline = Date().addingTimeInterval(1)
        while stoppedPipe != nil && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.01)
        }
        precondition(stoppedPipe == nil, "pending read retained the stopped packet pipe")
        precondition(flow.readCount() == 1, "stop requested another packet-flow read")
    }
}
