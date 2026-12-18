// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation
import NetworkExtension
@_implementationOnly import TunCore

public protocol TunnelPacketFlow: AnyObject {
    func readPackets(completionHandler: @escaping ([Data], [NSNumber]) -> Void)
    func writePackets(_ packets: [Data], withProtocols protocols: [NSNumber]) -> Bool
}

extension NEPacketTunnelFlow: TunnelPacketFlow {}

public enum PacketFlowError: LocalizedError {
    case invalidOutputPacket
    case writeRejected

    public var errorDescription: String? {
        switch self {
        case .invalidOutputPacket:
            return "Tunnel core emitted a packet without a supported IP family."
        case .writeRejected:
            return "NEPacketTunnelFlow rejected an outbound packet batch."
        }
    }
}

/// Owns the one outstanding `readPackets` call allowed for a packet flow.
final class PacketFlowAdapter {
    private final class Recipient {
        let id = UUID()
        let pipe: TTMobilePacketPipe
        let generation: Int64

        init(pipe: TTMobilePacketPipe, generation: Int64) {
            self.pipe = pipe
            self.generation = generation
        }
    }

    private let flow: TunnelPacketFlow
    private let stateQueue = DispatchQueue(label: "com.tunnly.tun.packet-flow.state")
    private let writerQueue = DispatchQueue(label: "com.tunnly.tun.packet-flow.writer")
    private let failureQueue: DispatchQueue
    private let onFailure: (PacketFlowError) -> Void

    private var pipe: TTMobilePacketPipe?
    private var recipient: Recipient?
    private var readPending = false

    public init(
        packetFlow: TunnelPacketFlow,
        failureQueue: DispatchQueue = .main,
        onFailure: @escaping (PacketFlowError) -> Void
    ) {
        flow = packetFlow
        self.failureQueue = failureQueue
        self.onFailure = onFailure
    }

    func attach(pipe: TTMobilePacketPipe) {
        stateQueue.sync { self.pipe = pipe }
        writerQueue.async { [weak self] in
            var generation: Int64 = 0
            while true {
                generation = pipe.waitGeneration(generation)
                guard generation >= 0, let adapter = self else { return }
                let expected = Recipient(pipe: pipe, generation: generation)
                let installed = adapter.stateQueue.sync {
                    guard adapter.pipe === pipe else { return false }
                    adapter.recipient = expected
                    adapter.beginReadIfNeeded()
                    return true
                }
                guard installed else { return }
                adapter.forwardOutput(for: expected)
            }
        }
    }

    func detach() { stateQueue.sync { recipient = nil; pipe = nil } }

    private func beginReadIfNeeded() {
        guard !readPending, let expectedID = recipient?.id else { return }
        readPending = true
        flow.readPackets { [weak self] packets, families in
            guard let self else { return }
            self.stateQueue.async {
                self.readPending = false
                if let current = self.recipient, current.id == expectedID {
                    for (packet, family) in zip(packets, families) where self.ipFamily(for: packet) == family {
                        _ = current.pipe.submit(for: current.generation, b: packet)
                    }
                }
                // A stale callback is discarded before this starts the next read.
                self.beginReadIfNeeded()
            }
        }
    }

    private func forwardOutput(for expected: Recipient) {
        while let packet = expected.pipe.receive(for: expected.generation), !packet.isEmpty {
            let written = stateQueue.sync {
                guard isCurrent(expected), expected.pipe.generation() == expected.generation else { return false }
                let family = ipFamily(for: packet)
                if let family, flow.writePackets([packet], withProtocols: [family]) { return true }
                recipient = nil
                expected.pipe.close()
                failureQueue.async {
                    guard self.stateQueue.sync(execute: { self.pipe === expected.pipe }) else { return }
                    self.onFailure(family == nil ? .invalidOutputPacket : .writeRejected)
                }
                return false
            }
            if !written { return }
        }
    }

    private func isCurrent(_ expected: Recipient) -> Bool {
        recipient?.id == expected.id && recipient?.generation == expected.generation
    }

    private func ipFamily(for packet: Data) -> NSNumber? {
        guard let first = packet.first else { return nil }
        switch first >> 4 {
        case 4:
            return NSNumber(value: AF_INET)
        case 6:
            return NSNumber(value: AF_INET6)
        default:
            return nil
        }
    }
}
