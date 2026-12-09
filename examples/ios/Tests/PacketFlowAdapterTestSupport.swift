// SPDX-License-Identifier: Apache-2.0
import Foundation

/// Test-only stand-in for the generated Go packet-pipe interface.
public final class TTMobilePacketPipe {
    private let condition = NSCondition()
    private var currentGeneration: Int64 = 0
    private var closed = false
    private var submitted: [Data] = []
    private var submitAttempts = 0
    private var output: [Data] = []
    private var receiveEntered = false

    public init() {}

    public func waitGeneration(_ after: Int64) -> Int64 {
        condition.lock()
        defer { condition.unlock() }
        while !closed && currentGeneration <= after { condition.wait() }
        return closed ? -1 : currentGeneration
    }

    public func generation() -> Int64 {
        condition.lock()
        defer { condition.unlock() }
        return currentGeneration
    }

    public func submit(for generation: Int64, b: Data) -> Bool {
        condition.lock()
        defer { condition.unlock() }
        submitAttempts += 1
        guard !closed, generation == currentGeneration else { return false }
        submitted.append(b)
        condition.broadcast()
        return true
    }

    public func receive(for generation: Int64) -> Data? {
        condition.lock()
        defer { condition.unlock() }
        receiveEntered = true
        condition.broadcast()
        while !closed && generation == currentGeneration && output.isEmpty { condition.wait() }
        guard !closed, generation == currentGeneration, !output.isEmpty else { return nil }
        return output.removeFirst()
    }

    public func close() {
        condition.lock()
        closed = true
        condition.broadcast()
        condition.unlock()
    }

    public func testOpen() {
        condition.lock()
        currentGeneration += 1
        condition.broadcast()
        condition.unlock()
    }

    public func testQueueOutput(_ packet: Data) {
        condition.lock()
        output.append(packet)
        condition.broadcast()
        condition.unlock()
    }

    public func testSubmitAttempts() -> Int {
        condition.lock()
        defer { condition.unlock() }
        return submitAttempts
    }

    public func testWaitForSubmitted(_ packet: Data, timeout: TimeInterval) -> Bool {
        condition.lock()
        defer { condition.unlock() }
        while !submitted.contains(packet) {
            guard condition.wait(until: Date().addingTimeInterval(timeout)) else { return false }
        }
        return true
    }

    public func testIsClosed() -> Bool {
        condition.lock()
        defer { condition.unlock() }
        return closed
    }

    public func testWaitForReceive(timeout: TimeInterval) -> Bool {
        condition.lock()
        defer { condition.unlock() }
        guard !receiveEntered else { return true }
        return condition.wait(until: Date().addingTimeInterval(timeout)) && receiveEntered
    }
}
