// SPDX-License-Identifier: Apache-2.0
import NetworkExtension
import SwiftUI
import UniformTypeIdentifiers

@main
struct HostApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
        }
    }
}

private struct ContentView: View {
    @State private var importing = false
    @State private var status = "Import a JSON configuration to enable the tunnel."
    @State private var measurement = ""
    @State private var diagnostics: SampleDiagnostics?
    @State private var connection: NETunnelProviderSession?

    var body: some View {
        Form {
            Text("Tunnly Tunnel Host")
                .font(.title2)
            Text(status)
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
            Button("Import configuration") { importing = true }
            Button("Connect", action: configureAndConnect)
            if let connection {
                Button("Disconnect") { connection.stopVPNTunnel(); status = "Disconnect requested." }
                Button("Read tunnel state") { send(.state) }
                if let diagnostics {
                    if diagnostics.balancer != nil {
                        Button("Start automatic selection") { send(.startAuto) }
                        Button("Stop automatic selection") { send(.stopAuto) }
                    }
                    if diagnostics.tag != nil {
                        Button("Measure outbound latency") { measurement = "Measuring…"; send(.probe) }
                        Button("Cancel measurement") { send(.cancelProbe) }
                        Text(measurement)
                    }
                }
            }
        }
        .onAppear {
            diagnostics = (try? ImportedTunnelStore.load())?.diagnostics
            NETunnelProviderManager.loadAllFromPreferences { managers, _ in
                DispatchQueue.main.async {
                    if connection == nil { connection = managers?.first?.connection as? NETunnelProviderSession }
                }
            }
        }
        .fileImporter(
            isPresented: $importing,
            allowedContentTypes: [.json],
            allowsMultipleSelection: false,
            onCompletion: importConfiguration
        )
    }

    private func importConfiguration(_ result: Result<[URL], Error>) {
        do {
            guard let url = try result.get().first else { return }
            guard url.startAccessingSecurityScopedResource() else {
                throw CocoaError(.fileReadNoPermission)
            }
            defer { url.stopAccessingSecurityScopedResource() }
            let configuration = try JSONDecoder().decode(
                ImportedTunnelConfiguration.self,
                from: Data(contentsOf: url)
            )
            if let connection, connection.status != .disconnected, connection.status != .invalid {
                guard connection.status == .connected else {
                    status = "Wait for the current tunnel operation to finish before importing."
                    return
                }
                replaceRunningProfile(with: configuration)
            } else {
                try ImportedTunnelStore.save(configuration)
                diagnostics = configuration.diagnostics
                status = "Configuration imported."
            }
        } catch {
            status = error.localizedDescription
        }
    }

    private func configureAndConnect() {
        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            if let error {
                updateStatus(error.localizedDescription)
                return
            }
            let manager = managers?.first ?? NETunnelProviderManager()
            let configuration = NETunnelProviderProtocol()
            configuration.providerBundleIdentifier = Bundle.main.object(
                forInfoDictionaryKey: "TUNNLY_TUNNEL_EXTENSION_BUNDLE_IDENTIFIER"
            ) as? String
            configuration.serverAddress = "Tunnly"
            manager.protocolConfiguration = configuration
            manager.localizedDescription = "Tunnly Tunnel"
            manager.isEnabled = true
            manager.saveToPreferences { error in
                guard error == nil else {
                    updateStatus(error!.localizedDescription)
                    return
                }
                manager.loadFromPreferences { error in
                    do {
                        if let error { throw error }
                        try manager.connection.startVPNTunnel()
                        DispatchQueue.main.async {
                            connection = manager.connection as? NETunnelProviderSession
                            status = "Connection requested."
                        }
                    } catch {
                        updateStatus(error.localizedDescription)
                    }
                }
            }
        }
    }

    private func send(_ command: DiagnosticCommand) {
        do {
            try send(ProviderCommand.diagnostic(command).encoded(), command: command)
        } catch {
            updateStatus(error.localizedDescription)
        }
    }

    private func replaceRunningProfile(with configuration: ImportedTunnelConfiguration) {
        do {
            try send(ProviderCommand.replace(configuration).encoded()) { response in
                guard response.hasPrefix("Profile replaced") else { return }
                DispatchQueue.main.async { diagnostics = configuration.diagnostics }
            }
        } catch {
            updateStatus(error.localizedDescription)
        }
    }

    private func send(_ message: Data, command: DiagnosticCommand? = nil, onReply: ((String) -> Void)? = nil) throws {
        func show(_ message: String) {
            guard !message.isEmpty else { return }
            DispatchQueue.main.async {
                switch command {
                case .some(.probe), .some(.cancelProbe): measurement = message
                default: status = message
                }
            }
        }
        guard let connection else { throw TunnelMessageError.noSession }
        try connection.sendProviderMessage(message) { response in
            let reply = response.map { String(decoding: $0, as: UTF8.self) } ?? "No reply from the tunnel"
            show(reply)
            onReply?(reply)
        }
    }

    private func updateStatus(_ value: String) {
        DispatchQueue.main.async { status = value }
    }
}

private enum TunnelMessageError: LocalizedError {
    case noSession

    var errorDescription: String? { "No tunnel session" }
}
