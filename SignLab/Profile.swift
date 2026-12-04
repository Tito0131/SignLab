import Foundation
#if canImport(Security)
import Security
#endif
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
    var cmsCheck: CMSCheck? = nil
    var nestedCMSCheck: CMSCheck? = nil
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

struct CMSCheck: Codable {
    var status: String = "Unsupported or malformed CMS; not evaluated"
    var evaluationStage: String? = nil
    var digestAlgorithm: String? = nil
    var digestOIDHex: String? = nil
    var signatureOIDHex: String? = nil
    var legacyDigest: Bool? = nil
    var contentDigestMatches: Bool? = nil
    var signerFingerprint: String? = nil
    var signatureMatches: Bool? = nil
    var basicCertificateTrust: Bool? = nil
    var signerMatchesProfileCertificate: Bool? = nil
    let limitation: String = "Limited single-signer CMS check; not Apple-specific signing policy, revocation, alternate CodeDirectory authentication or iOS launch authorization."
}

// RFC 5652 single-signer, DER, id-data, signed-attributes subset.
// Verify only existing bytes using public Security APIs. Unsupported cases
// fail closed as not evaluated; no custom trust anchors or clock changes.
enum CMSInspector {
    private static let cmsOID: [UInt8] = [0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x07]
    private static let attrOID: [UInt8] = [0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x09]
    private static let sha1OID: [UInt8] = [0x2b,0x0e,0x03,0x02,0x1a]
    private static let sha2OID: [UInt8] = [0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02]
    private static let rsaOID: [UInt8] = [0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01]
    private static let ecdsaOID: [UInt8] = [0x2a,0x86,0x48,0xce,0x3d,0x04,0x03]
    private static func done(_ r: DERReader) -> Bool { r.offset == r.bytes.count }
    private static func peek(_ r: DERReader) -> UInt8? { done(r) ? nil : r.bytes[r.offset] }
    private static func algorithm(_ r: inout DERReader) throws -> [UInt8] {
        var a = DERReader(bytes: try r.node(0x30))
        let oid = try a.node(0x06)
        if !done(a) { guard try a.node(0x05).isEmpty else { throw ProfileError.invalid } }
        guard done(a) else { throw ProfileError.invalid }
        return oid
    }
    private static func identity(_ certificate: Data) throws -> (issuer: [UInt8], serial: [UInt8]) {
        var input = DERReader(bytes: Array(certificate))
        var cert = DERReader(bytes: try input.node(0x30))
        var tbs = DERReader(bytes: try cert.node(0x30))
        if peek(tbs) == 0xa0 { _ = try tbs.node(0xa0) }
        let serial = try tbs.node(0x02)
        _ = try tbs.node(0x30)
        return (try tbs.node(0x30), serial)
    }
    static func inspect(_ data: Data, detached: Data? = nil, allowedFingerprints: Set<String>? = nil) -> CMSCheck {
        var result = CMSCheck()
        #if canImport(CryptoKit) && canImport(Security)
        do {
            result.evaluationStage = "Input bounds"
            guard data.count <= 8 * 1024 * 1024, (detached?.count ?? 0) <= 8 * 1024 * 1024 else { throw ProfileError.tooLarge }
            result.evaluationStage = "ContentInfo"
            var input = DERReader(bytes: Array(data))
            var content = DERReader(bytes: try input.node(0x30))
            guard done(input), try content.node(0x06) == cmsOID + [2] else { throw ProfileError.invalid }
            var explicit = DERReader(bytes: try content.node(0xa0))
            var signed = DERReader(bytes: try explicit.node(0x30))
            result.evaluationStage = "SignedData version"
            guard done(content), done(explicit), try signed.node(0x02) == [1] else { throw ProfileError.invalid }
            result.evaluationStage = "Digest algorithm set"
            var algorithms = DERReader(bytes: try signed.node(0x31))
            let digestOID = try algorithm(&algorithms)
            result.digestOIDHex = digestOID.map { String(format: "%02x", $0) }.joined()
            guard done(algorithms) else { throw ProfileError.invalid }
            result.evaluationStage = "Encapsulated content"
            var encapsulated = DERReader(bytes: try signed.node(0x30))
            guard try encapsulated.node(0x06) == cmsOID + [1] else { throw ProfileError.invalid }
            let payload: Data
            if let detached = detached {
                guard done(encapsulated) else { throw ProfileError.invalid }
                payload = detached
            } else {
                var wrapped = DERReader(bytes: try encapsulated.node(0xa0))
                payload = Data(try wrapped.node(0x04))
                guard done(wrapped), done(encapsulated) else { throw ProfileError.invalid }
            }
            result.evaluationStage = "Certificate set"
            var certSet = DERReader(bytes: try signed.node(0xa0))
            var certificates: [Data] = []
            while !done(certSet) {
                guard certificates.count < 16 else { throw ProfileError.tooLarge }
                let start = certSet.offset
                _ = try certSet.node(0x30)
                guard certSet.offset - start <= 1024 * 1024 else { throw ProfileError.tooLarge }
                certificates.append(Data(certSet.bytes[start..<certSet.offset]))
            }
            // Revocation info and multi-signer CMS are outside this subset.
            result.evaluationStage = "SignerInfo structure"
            var signers = DERReader(bytes: try signed.node(0x31))
            var signer = DERReader(bytes: try signers.node(0x30))
            guard done(signed), done(signers), try signer.node(0x02) == [1] else { throw ProfileError.invalid }
            result.evaluationStage = "Signer identifier"
            var sid = DERReader(bytes: try signer.node(0x30))
            let issuer = try sid.node(0x30), serial = try sid.node(0x02)
            guard done(sid), try algorithm(&signer) == digestOID else { throw ProfileError.invalid }
            result.evaluationStage = "Signed attributes"
            let attrsStart = signer.offset
            var attrs = DERReader(bytes: try signer.node(0xa0))
            var signedBytes = Data(signer.bytes[attrsStart..<signer.offset])
            signedBytes[0] = 0x31
            var declaredDigest: Data? = nil, typeSeen = false, seen = Set<Data>()
            var prior: [UInt8]? = nil
            var count = 0
            while !done(attrs) {
                count += 1
                guard count <= 64 else { throw ProfileError.tooLarge }
                let start = attrs.offset
                var attr = DERReader(bytes: try attrs.node(0x30))
                let encoded = Array(attrs.bytes[start..<attrs.offset])
                if let prior = prior, encoded.lexicographicallyPrecedes(prior) { throw ProfileError.invalid }
                prior = encoded
                let oid = try attr.node(0x06)
                guard seen.insert(Data(oid)).inserted else { throw ProfileError.invalid }
                var values = DERReader(bytes: try attr.node(0x31))
                guard done(attr) else { throw ProfileError.invalid }
                if oid == attrOID + [3] {
                    guard try values.node(0x06) == cmsOID + [1], done(values) else { throw ProfileError.invalid }
                    typeSeen = true
                } else if oid == attrOID + [4] {
                    declaredDigest = Data(try values.node(0x04))
                    guard done(values) else { throw ProfileError.invalid }
                }
            }
            guard typeSeen, let declaredDigest = declaredDigest else { throw ProfileError.invalid }
            result.evaluationStage = "Signature algorithm encoding"
            let sigOID = try algorithm(&signer)
            result.signatureOIDHex = sigOID.map { String(format: "%02x", $0) }.joined()
            let signature = Data(try signer.node(0x04))
            if peek(signer) == 0xa1 { _ = try signer.node(0xa1) }
            guard done(signer), !signature.isEmpty else { throw ProfileError.invalid }
            let digest: Data
            let rsa: SecKeyAlgorithm, ec: SecKeyAlgorithm?
            let rsaSuffix: UInt8, ecSuffix: UInt8
            result.evaluationStage = "Digest algorithm support"
            switch digestOID {
            case sha1OID:
                // Historical signature inspection only. SHA-1 is collision-weak.
                result.digestAlgorithm = "SHA-1"; digest = Data(Insecure.SHA1.hash(data: payload))
                rsa = .rsaSignatureMessagePKCS1v15SHA1; ec = nil; rsaSuffix = 5; ecSuffix = 0
            case sha2OID + [1]:
                result.digestAlgorithm = "SHA-256"; digest = Data(SHA256.hash(data: payload))
                rsa = .rsaSignatureMessagePKCS1v15SHA256; ec = .ecdsaSignatureMessageX962SHA256; rsaSuffix = 11; ecSuffix = 2
            case sha2OID + [2]:
                result.digestAlgorithm = "SHA-384"; digest = Data(SHA384.hash(data: payload))
                rsa = .rsaSignatureMessagePKCS1v15SHA384; ec = .ecdsaSignatureMessageX962SHA384; rsaSuffix = 12; ecSuffix = 3
            case sha2OID + [3]:
                result.digestAlgorithm = "SHA-512"; digest = Data(SHA512.hash(data: payload))
                rsa = .rsaSignatureMessagePKCS1v15SHA512; ec = .ecdsaSignatureMessageX962SHA512; rsaSuffix = 13; ecSuffix = 4
            default:
                result.status = "Unsupported digest algorithm; not evaluated"; return result
            }
            result.legacyDigest = digestOID == sha1OID
            result.contentDigestMatches = digest == declaredDigest
            result.evaluationStage = "Signer certificate selection"
            let matches = certificates.filter { cert in
                guard let identity = try? identity(cert) else { return false }
                return identity.issuer == issuer && identity.serial == serial
            }
            guard matches.count == 1, let signerData = matches.first,
                  let cert = SecCertificateCreateWithData(nil, signerData as CFData),
                  let key = SecCertificateCopyKey(cert) else {
                result.status = "Signer certificate not uniquely identified"; return result
            }
            result.signerFingerprint = SHA256.hash(data: signerData).map { String(format: "%02x", $0) }.joined()
            if let allowed = allowedFingerprints, !allowed.isEmpty, let hash = result.signerFingerprint {
                result.signerMatchesProfileCertificate = allowed.contains(hash)
            }
            result.evaluationStage = "Signature algorithm support"
            let selected: SecKeyAlgorithm
            if sigOID == rsaOID + [1] || sigOID == rsaOID + [rsaSuffix] { selected = rsa }
            else if let ec = ec, sigOID == ecdsaOID + [ecSuffix] { selected = ec }
            else { result.status = "Unsupported signature algorithm"; return result }
            guard SecKeyIsAlgorithmSupported(key, .verify, selected) else {
                result.status = "Unsupported key or signature algorithm"; return result
            }
            result.evaluationStage = "Public-key signature verification"
            result.signatureMatches = SecKeyVerifySignature(key, selected, signedBytes as CFData, signature as CFData, nil)
            result.basicCertificateTrust = CertificateInspector.inspect(signerData, additionalCertificates: certificates).offlineChain?.trusted
            result.evaluationStage = "Completed"
            result.status = result.contentDigestMatches == true && result.signatureMatches == true
                ? (result.legacyDigest == true ? "Legacy SHA-1 payload digest and signer signature match; collision-weak" : "Payload digest and signer signature match")
                : "Digest or signature mismatch"
        } catch { return result }
        #endif
        return result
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
            verification: "See separate outer and nested CMS results. Basic certificate trust does not establish Apple-specific authorization.",
            profileUUID: root["UUID"] as? String, classification: classification, certificates: Array(certs.prefix(16)).map(CertificateInspector.inspect), profileSHA256: profileHash, cmsCertificateInventory: certificateInventory(signed), derProfilePresent: root["DER-Encoded-Profile"] is Data, derProfileByteCount: (root["DER-Encoded-Profile"] as? Data)?.count, cmsCheck: CMSInspector.inspect(data), nestedCMSCheck: (root["DER-Encoded-Profile"] as? Data).map { CMSInspector.inspect($0) })
    }
}
