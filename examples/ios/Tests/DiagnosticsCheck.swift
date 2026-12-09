// SPDX-License-Identifier: Apache-2.0
import Foundation

@main
struct DiagnosticsCheck {
    static func main() throws {
        let legacy = Data(#"{"kind":"awg","raw":"fixture"}"#.utf8)
        let legacyConfig = try JSONDecoder().decode(ImportedTunnelConfiguration.self, from: legacy)
        precondition(legacyConfig.diagnostics == nil && legacyConfig.kind == "awg")
        let profile = Data(#"{"kind":"xray","raw":"fixture","diagnostics":{"url":"https://probe.example.test/","expectedStatus":200,"tag":"out-b","balancer":"main"}}"#.utf8)
        let config = try JSONDecoder().decode(ImportedTunnelConfiguration.self, from: profile)
        let roundTrip = try JSONDecoder().decode(ImportedTunnelConfiguration.self, from: JSONEncoder().encode(config)).diagnostics
        precondition(roundTrip?.url == "https://probe.example.test/" && roundTrip?.expectedStatus == 200)
        precondition(roundTrip?.tag == "out-b" && roundTrip?.balancer == "main")
        let commands: [DiagnosticCommand] = [.state, .startAuto, .stopAuto, .probe, .cancelProbe]
        for command in commands {
            precondition(DiagnosticCommand(message: Data(command.rawValue.utf8)) == command)
        }
        precondition(DiagnosticCommand(message: Data("restart".utf8)) == nil)
        precondition(DiagnosticCommand(message: Data([0xff])) == nil)
        precondition(DiagnosticCommand(message: Data(repeating: 0x61, count: 17)) == nil)
        let replacement = try ProviderCommand.replace(config).encoded()
        guard case .replace(let decoded)? = ProviderCommand(message: replacement) else {
            preconditionFailure("replacement command did not decode")
        }
        precondition(decoded.raw == config.raw && decoded.interfacePlan?.mtu == config.interfacePlan?.mtu)
    }
}
