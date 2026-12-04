import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif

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
    let profileUUID: String?
    let classification: String?
    let certificates: [CertificateSummary]?
    var profileSHA256: String? = nil
    var cmsCertificateInventory: CMSCertificateInventory? = nil
    var derProfilePresent: Bool? = nil
    var derProfileByteCount: Int? = nil
}

struct CMSCertificateInventory: Codable {
    let x509ChoiceCount: Int
    let otherChoiceCount: Int
    let status: String
    var members: [ChainMember]? = nil
}

enum ProfileError: LocalizedError {
    case invalid, tooLarge
    var errorDescription: String? {
        switch self { case .invalid: return "Unsupported or malformed provisioning profile."; case .tooLarge: return "Input exceeds the supported inspection limit." }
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
    // CMS CertificateSet choices are untrusted metadata. This does not
    // identify the signer, validate a chain, or authenticate the payload.
    static func certificateInventory(_ reader: DERReader, certificateSink: ((Data) -> Void)? = nil) -> CMSCertificateInventory {
        var signed = reader
        guard signed.offset < signed.bytes.count, signed.bytes[signed.offset] == 0xa0 else {
            return CMSCertificateInventory(x509ChoiceCount: 0, otherChoiceCount: 0, status: "CertificateSet not present")
        }
        var x509 = 0, other = 0
        var members: [ChainMember] = []
        do {
            var set = DERReader(bytes: try signed.node(0xa0))
            while set.offset < set.bytes.count {
                guard x509 + other < 128 else { throw ProfileError.tooLarge }
                let tag = set.bytes[set.offset]
                guard tag == 0x30 || (0xa0...0xa3).contains(tag) else { throw ProfileError.invalid }
                let start = set.offset
                _ = try set.node(tag)
                if tag == 0x30 {
                    x509 += 1
                    if members.count < 16 && set.offset - start <= 1024 * 1024 {
                        let certificate = Data(set.bytes[start..<set.offset])
                        members.append(CertificateInspector.inventoryMember(certificate))
                        certificateSink?(certificate)
                    }
                } else { other += 1 }
            }
            return CMSCertificateInventory(x509ChoiceCount: x509, otherChoiceCount: other, status: "Unverified certificate choices inventoried", members: members)
        } catch {
            return CMSCertificateInventory(x509ChoiceCount: x509, otherChoiceCount: other, status: "Partial or malformed certificate inventory", members: members)
        }
    }
    // Detached CMS content is supported here for inventory only. No signer,
    // signed attributes, certificate trust or signature is authenticated.
    static func detachedCMSInventory(_ data: Data, certificateSink: ((Data) -> Void)? = nil) throws -> CMSCertificateInventory {
        guard data.count <= 8 * 1024 * 1024 else { throw ProfileError.tooLarge }
        var outer = DERReader(bytes: Array(data))
        var content = DERReader(bytes: try outer.node(0x30))
        guard outer.offset == outer.bytes.count,
              try content.node(0x06) == [0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x07,0x02] else { throw ProfileError.invalid }
        var explicit = DERReader(bytes: try content.node(0xa0))
        var signed = DERReader(bytes: try explicit.node(0x30))
        guard content.offset == content.bytes.count, explicit.offset == explicit.bytes.count else { throw ProfileError.invalid }
        _ = try signed.node(0x02)
        _ = try signed.node(0x31)
        var encapsulated = DERReader(bytes: try signed.node(0x30))
        guard try encapsulated.node(0x06) == [0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x07,0x01] else { throw ProfileError.invalid }
        if encapsulated.offset < encapsulated.bytes.count { _ = try encapsulated.node(0xa0) }
        guard encapsulated.offset == encapsulated.bytes.count else { throw ProfileError.invalid }
        return certificateInventory(signed, certificateSink: certificateSink)
    }
    static func inspect(_ data: Data, source: String, entitlementSink: (([String: Any]) -> Void)? = nil) throws -> ProfileSummary {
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
        // Values remain in memory only for the optional local comparison.
        entitlementSink?(entitlements)
        // Do not export UDIDs, certificate blobs, raw entitlement values, or account identifiers.
        let appID = (entitlements["application-identifier"] as? String).flatMap { value -> String? in
            guard let dot = value.firstIndex(of: ".") else { return nil }
            return String(value[value.index(after: dot)...])
        }
        let devices = (root["ProvisionedDevices"] as? [String])?.count ?? 0
        let allDevices = root["ProvisionsAllDevices"] as? Bool ?? false
        let debugging = entitlements["get-task-allow"] as? Bool
        let classification = debugging == true ? "Development (inferred)" : allDevices ? "All-device distribution (inferred)" : devices > 0 ? "Device-limited distribution (inferred)" : "Other or unknown distribution"
        let certs = (root["DeveloperCertificates"] as? [Data]) ?? []
        var profileHash: String? = nil
        #if canImport(CryptoKit)
        profileHash = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        #endif
        return ProfileSummary(name: root["Name"] as? String, creation: root["CreationDate"] as? Date,
            expiration: root["ExpirationDate"] as? Date, appIdentifier: appID,
            deviceCount: (root["ProvisionedDevices"] as? [String])?.count ?? 0,
            certificateCount: (root["DeveloperCertificates"] as? [Data])?.count ?? 0,
            entitlementKeys: entitlements.keys.sorted(), developmentDebugging: entitlements["get-task-allow"] as? Bool,
            allDevices: root["ProvisionsAllDevices"] as? Bool, source: source,
            verification: "Profile CMS authenticity not verified; certificate trust results are separate.",
            profileUUID: root["UUID"] as? String, classification: classification, certificates: Array(certs.prefix(16)).map(CertificateInspector.inspect), profileSHA256: profileHash, cmsCertificateInventory: certificateInventory(signed), derProfilePresent: root["DER-Encoded-Profile"] is Data, derProfileByteCount: (root["DER-Encoded-Profile"] as? Data)?.count)
    }
}
