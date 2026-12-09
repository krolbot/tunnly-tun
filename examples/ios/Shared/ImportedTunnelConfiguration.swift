// SPDX-License-Identifier: Apache-2.0
import Foundation
#if canImport(Security)
import Security
#endif

struct SampleInterfacePlan: Codable {
    let addresses: [String]
    let routes: [String]
    let dns: [String]
    let searchDomains: [String]?
    let mtu: Int
}

struct ImportedTunnelConfiguration: Codable {
    let kind: String
    let raw: String
    let assets: String?
    let interfacePlan: SampleInterfacePlan?
    let diagnostics: SampleDiagnostics?
}

struct SampleDiagnostics: Codable {
    let url: String
    let expectedStatus: Int?
    let tag: String?
    let balancer: String?
}

enum DiagnosticCommand: String {
    case state, startAuto, stopAuto, probe, cancelProbe

    init?(message: Data) {
        guard message.count <= 16, let name = String(data: message, encoding: .utf8) else { return nil }
        self.init(rawValue: name)
    }
}

struct ProfileReplacementRequest: Codable {
    let configuration: ImportedTunnelConfiguration
}

enum ProviderCommand {
    case diagnostic(DiagnosticCommand)
    case replace(ImportedTunnelConfiguration)

    init?(message: Data) {
        if let diagnostic = DiagnosticCommand(message: message) {
            self = .diagnostic(diagnostic)
        } else if let request = try? JSONDecoder().decode(ProfileReplacementRequest.self, from: message) {
            self = .replace(request.configuration)
        } else {
            return nil
        }
    }

    func encoded() throws -> Data {
        switch self {
        case .diagnostic(let command): return Data(command.rawValue.utf8)
        case .replace(let configuration):
            return try JSONEncoder().encode(ProfileReplacementRequest(configuration: configuration))
        }
    }
}

enum ImportedTunnelStore {
    private static let service = "com.tunnly.tun.imported-profile"
    private static let account = "active"
    private static let legacyKey = "imported-tunnel-profile"

    static func save(_ configuration: ImportedTunnelConfiguration) throws {
        let data = try JSONEncoder().encode(configuration)
        try saveProtected(data)
        legacyDefaults?.removeObject(forKey: legacyKey)
    }

    static func load() throws -> ImportedTunnelConfiguration {
        if let data = try loadProtected() {
            return try JSONDecoder().decode(ImportedTunnelConfiguration.self, from: data)
        }
        guard let data = legacyDefaults?.data(forKey: legacyKey) else { throw StoreError.missingConfiguration }
        let configuration = try JSONDecoder().decode(ImportedTunnelConfiguration.self, from: data)
        try? save(configuration) // Keep the legacy profile if protected storage is unavailable.
        return configuration
    }

    private static var legacyDefaults: UserDefaults? {
        guard let identifier = Bundle.main.object(forInfoDictionaryKey: "TUNNLY_APP_GROUP") as? String,
              !identifier.isEmpty else { return nil }
        return UserDefaults(suiteName: identifier)
    }

    private static var accessGroup: String? {
        guard let value = Bundle.main.object(forInfoDictionaryKey: "TUNNLY_KEYCHAIN_ACCESS_GROUP") as? String,
              !value.isEmpty else { return nil }
        return value
    }

    private static func saveProtected(_ data: Data) throws {
        #if os(iOS)
        guard let accessGroup else { throw StoreError.missingKeychainAccessGroup }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: accessGroup
        ]
        let status = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecSuccess { return }
        guard status == errSecItemNotFound else { throw StoreError.protectedStorageUnavailable }
        var item = query
        item[kSecValueData as String] = data
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        guard SecItemAdd(item as CFDictionary, nil) == errSecSuccess else {
            throw StoreError.protectedStorageUnavailable
        }
        #else
        throw StoreError.protectedStorageUnavailable
        #endif
    }

    private static func loadProtected() throws -> Data? {
        #if os(iOS)
        guard let accessGroup else { throw StoreError.missingKeychainAccessGroup }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: accessGroup,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecReturnData as String: true
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else {
            throw StoreError.protectedStorageUnavailable
        }
        return data
        #else
        throw StoreError.protectedStorageUnavailable
        #endif
    }

    enum StoreError: LocalizedError {
        case missingKeychainAccessGroup
        case missingConfiguration
        case protectedStorageUnavailable

        var errorDescription: String? {
            switch self {
            case .missingKeychainAccessGroup:
                return "Set TUNNLY_KEYCHAIN_ACCESS_GROUP to an entitled Keychain access group."
            case .missingConfiguration:
                return "Import a tunnel configuration before connecting."
            case .protectedStorageUnavailable:
                return "Protected profile storage is unavailable."
            }
        }
    }
}
