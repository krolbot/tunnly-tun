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

    var body: some View {
        VStack(spacing: 16) {
            Text("Tunnly Tunnel Host")
                .font(.title2)
            Text(status)
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
            Button("Import configuration") { importing = true }
            Button("Connect", action: configureAndConnect)
        }
        .padding()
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
            try ImportedTunnelStore.save(configuration)
            status = "Configuration imported."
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
                        updateStatus("Connection requested.")
                    } catch {
                        updateStatus(error.localizedDescription)
                    }
                }
            }
        }
    }

    private func updateStatus(_ value: String) {
        DispatchQueue.main.async { status = value }
    }
}
