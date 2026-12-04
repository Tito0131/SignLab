import Foundation

struct ProfileSummary: Codable {
    let name: String?
    let creation: Date?
    let expiration: Date?
    let appIdentifier: String?
    let deviceCount: Int
    let certificateCount: Int
    let entitlementKeys: [String]
    let developmentDebugging: Bool?
    let allDevices: Bool?
    let source: String
    let verification: String
}

enum ProfileError: LocalizedError {
    case invalid, tooLarge
    var errorDescription: String? {
        switch self { case .invalid: return "Unsupported or malformed provisioning profile."; case .tooLarge: return "Profile exceeds the 8 MB inspection limit." }
    }
}

// Strict, bounded DER container reader. Extracts metadata only; does not authenticate CMS.
struct DERReader {
    let bytes: [UInt8]
    var offset = 0
    mutating func node(_ tag: UInt8) throws -> [UInt8] {
        guard offset < bytes.count, bytes[offset] == tag else { throw ProfileError.invalid }
        offset += 1
        guard offset < bytes.count else { throw ProfileError.invalid }
        let first = Int(bytes[offset]); offset += 1
        var length = first
        if first >= 128 {
            let count = first & 127
            guard count > 0, count <= 4, count <= bytes.count - offset, bytes[offset] != 0 else { throw ProfileError.invalid }
            length = 0
            for _ in 0..<count { length = length * 256 + Int(bytes[offset]); offset += 1 }
            guard length >= 128 else { throw ProfileError.invalid }
        }
        guard length <= bytes.count - offset else { throw ProfileError.invalid }
        let value = Array(bytes[offset..<(offset + length)])
        offset += length
        return value
    }
}

enum ProfileInspector {
    static func inspect(_ data: Data, source: String) throws -> ProfileSummary {
        guard data.count <= 8 * 1024 * 1024 else { throw ProfileError.tooLarge }
        var outer = DERReader(bytes: Array(data))
        var content = DERReader(bytes: try outer.node(0x30))
        guard outer.offset == outer.bytes.count,
              try content.node(0x06) == [0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x07,0x02] else { throw ProfileError.invalid }
        var explicit = DERReader(bytes: try content.node(0xa0))
        var signed = DERReader(bytes: try explicit.node(0x30))
        _ = try signed.node(0x02)
        _ = try signed.node(0x31)
        var encapsulated = DERReader(bytes: try signed.node(0x30))
        guard try encapsulated.node(0x06) == [0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x07,0x01] else { throw ProfileError.invalid }
        var wrapped = DERReader(bytes: try encapsulated.node(0xa0))
        let plist = Data(try wrapped.node(0x04))
        guard wrapped.offset == wrapped.bytes.count, encapsulated.offset == encapsulated.bytes.count,
              let root = try PropertyListSerialization.propertyList(from: plist, options: [], format: nil) as? [String: Any],
              let entitlements = root["Entitlements"] as? [String: Any],
              root["ExpirationDate"] is Date else { throw ProfileError.invalid }
        // Do not export UDIDs, certificate blobs, raw entitlement values, or account identifiers.
        let appID = (entitlements["application-identifier"] as? String).flatMap { value -> String? in
            guard let dot = value.firstIndex(of: ".") else { return nil }
            return String(value[value.index(after: dot)...])
        }
        return ProfileSummary(name: root["Name"] as? String, creation: root["CreationDate"] as? Date,
            expiration: root["ExpirationDate"] as? Date, appIdentifier: appID,
            deviceCount: (root["ProvisionedDevices"] as? [String])?.count ?? 0,
            certificateCount: (root["DeveloperCertificates"] as? [Data])?.count ?? 0,
            entitlementKeys: entitlements.keys.sorted(), developmentDebugging: entitlements["get-task-allow"] as? Bool,
            allDevices: root["ProvisionsAllDevices"] as? Bool, source: source,
            verification: "Metadata only; CMS signature and certificate trust not verified.")
    }
}
