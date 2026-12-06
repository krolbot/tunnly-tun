// SPDX-License-Identifier: Apache-2.0
import Foundation

struct SampleInterfacePlan: Codable {
    let addresses: [String]
    let routes: [String]
    let dns: [String]
    let mtu: Int
}

struct ImportedTunnelConfiguration: Codable {
    let kind: String
    let raw: String
    let assets: String?
    let interfacePlan: SampleInterfacePlan?
}

enum ImportedTunnelStore {
    private static let key = "imported-tunnel-profile"

    static func save(_ configuration: ImportedTunnelConfiguration) throws {
        guard let defaults = defaults else { throw StoreError.missingAppGroup }
        defaults.set(try JSONEncoder().encode(configuration), forKey: key)
    }

    static func load() throws -> ImportedTunnelConfiguration {
        guard let defaults = defaults else { throw StoreError.missingAppGroup }
        guard let data = defaults.data(forKey: key) else { throw StoreError.missingConfiguration }
        return try JSONDecoder().decode(ImportedTunnelConfiguration.self, from: data)
    }

    private static var defaults: UserDefaults? {
        guard let identifier = Bundle.main.object(forInfoDictionaryKey: "TUNNLY_APP_GROUP") as? String,
              !identifier.isEmpty else { return nil }
        return UserDefaults(suiteName: identifier)
    }

    enum StoreError: LocalizedError {
        case missingAppGroup
        case missingConfiguration

        var errorDescription: String? {
            switch self {
            case .missingAppGroup:
                return "Set TUNNLY_APP_GROUP to an entitled App Group identifier."
            case .missingConfiguration:
                return "Import a tunnel configuration before connecting."
            }
        }
    }
}
