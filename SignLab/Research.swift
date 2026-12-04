import Foundation
import CoreFoundation
#if canImport(CryptoKit)
import CryptoKit
#endif
#if canImport(Security)
import Security
#endif

struct CertificateSummary: Codable {
    let notBefore: Date?
    let notAfter: Date?
    let issuer: String?
    let sha256: String?
    let localTrust: String
    let metadataStatus: String
    var offlineChain: OfflineChainSummary? = nil
}

struct ChainMember: Codable {
    let issuer: String?
    let notBefore: Date?
    let notAfter: Date?
    let sha256: String?
}

struct OfflineChainSummary: Codable {
    let trusted: Bool
    let errorDomain: String?
    let errorCode: Int?
    let evaluatedCertificateCount: Int
    let members: [ChainMember]
    var errorMessage: String? = nil
}

// All inspection is read-only. A certificate being locally trusted does not
// authenticate the provisioning profile or prove that iOS accepts an app.
enum CertificateInspector {
    static func inspect(_ data: Data) -> CertificateSummary {
        inspect(data, additionalCertificates: [])
    }
    static func inspect(_ data: Data, additionalCertificates: [Data]) -> CertificateSummary {
        let parsed = try? metadata(data)
        var fingerprint: String? = nil
        #if canImport(CryptoKit)
        fingerprint = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        #endif
        var trustStatus = "Offline certificate trust not evaluated"
        var chain: OfflineChainSummary? = nil
        #if canImport(Security)
        if let cert = SecCertificateCreateWithData(nil, data as CFData) {
            // Supplemental CMS entries are untrusted chain candidates, never custom trust anchors.
            let candidates = [cert] + additionalCertificates.prefix(15).filter { $0 != data && $0.count <= 1024 * 1024 }.compactMap {
                SecCertificateCreateWithData(nil, $0 as CFData)
            }
            var trust: SecTrust?
            if SecTrustCreateWithCertificates(candidates as CFArray, SecPolicyCreateBasicX509(), &trust) == errSecSuccess,
               let trust = trust, SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess {
                var failure: CFError?
                let accepted = SecTrustEvaluateWithError(trust, &failure)
                trustStatus = accepted ? "Trusted by local basic X.509 policy" : "Not established by local basic X.509 policy (chain may be incomplete)"
                let evaluated = SecTrustCopyCertificateChain(trust) as? [SecCertificate] ?? []
                let members = evaluated.prefix(16).map { member -> ChainMember in
                    let der = SecCertificateCopyData(member) as Data
                    let info = try? metadata(der)
                    var hash: String? = nil
                    #if canImport(CryptoKit)
                    hash = SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
                    #endif
                    return ChainMember(issuer: info?.2, notBefore: info?.0, notAfter: info?.1, sha256: hash)
                }
                chain = OfflineChainSummary(trusted: accepted,
                    errorDomain: failure.map { CFErrorGetDomain($0) as String },
                    errorCode: failure.map { CFErrorGetCode($0) },
                    evaluatedCertificateCount: evaluated.count, members: members,
                    errorMessage: failure.flatMap { err in
                        guard CFErrorGetDomain(err) as String == "NSOSStatusErrorDomain",
                              let code = Int32(exactly: CFErrorGetCode(err)) else { return nil }
                        return SecCopyErrorMessageString(code, nil).map { $0 as String }
                    })
            }
        } else { trustStatus = "Invalid certificate encoding" }
        #endif
        return CertificateSummary(notBefore: parsed?.0, notAfter: parsed?.1, issuer: parsed?.2,
            sha256: fingerprint, localTrust: trustStatus, metadataStatus: parsed == nil ? "Certificate metadata unavailable" : "Parsed X.509 metadata; not proof of signature validity", offlineChain: chain)
    }
    static func inventoryMember(_ data: Data) -> ChainMember {
        let parsed = try? metadata(data)
        var hash: String? = nil
        #if canImport(CryptoKit)
        hash = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        #endif
        return ChainMember(issuer: parsed?.2, notBefore: parsed?.0, notAfter: parsed?.1, sha256: hash)
    }
    static func metadata(_ data: Data) throws -> (Date, Date, String?) {
        guard data.count <= 1024 * 1024 else { throw ProfileError.tooLarge }
        var input = DERReader(bytes: Array(data))
        var cert = DERReader(bytes: try input.node(0x30))
        guard input.offset == input.bytes.count else { throw ProfileError.invalid }
        var tbs = DERReader(bytes: try cert.node(0x30))
        if tbs.bytes.first == 0xa0 { _ = try tbs.node(0xa0) }
        _ = try tbs.node(0x02) // serial: never exported
        _ = try tbs.node(0x30) // algorithm
        let issuer = try tbs.node(0x30)
        var validity = DERReader(bytes: try tbs.node(0x30))
        let begin = try time(&validity)
        let end = try time(&validity)
        guard validity.offset == validity.bytes.count, begin <= end else { throw ProfileError.invalid }
        return (begin, end, commonName(issuer))
    }
    private static func time(_ reader: inout DERReader) throws -> Date {
        guard reader.offset < reader.bytes.count else { throw ProfileError.invalid }
        let tag = reader.bytes[reader.offset]
        guard tag == 0x17 || tag == 0x18 else { throw ProfileError.invalid }
        let raw = try reader.node(tag)
        let n = tag == 0x17 ? 13 : 15
        guard raw.count == n, raw.last == 90, raw.dropLast().allSatisfy({ (48...57).contains($0) }) else { throw ProfileError.invalid }
        var value = String(decoding: raw, as: UTF8.self)
        if tag == 0x17 { value = (Int(value.prefix(2))! >= 50 ? "19" : "20") + value }
        let f = DateFormatter(); f.locale = Locale(identifier: "en_US_POSIX"); f.calendar = Calendar(identifier: .gregorian); f.timeZone = TimeZone(secondsFromGMT: 0); f.dateFormat = "yyyyMMddHHmmss'Z'"; f.isLenient = false
        guard let date = f.date(from: value), f.string(from: date) == value else { throw ProfileError.invalid }
        return date
    }
    private static func commonName(_ bytes: [UInt8]) -> String? {
        var name = DERReader(bytes: bytes)
        while name.offset < name.bytes.count {
            guard let set = try? name.node(0x31) else { return nil }
            var rdn = DERReader(bytes: set)
            while rdn.offset < rdn.bytes.count {
                guard let seq = try? rdn.node(0x30) else { return nil }
                var item = DERReader(bytes: seq)
                guard let oid = try? item.node(0x06), item.offset < item.bytes.count else { continue }
                let tag = item.bytes[item.offset]
                if oid == [0x55, 0x04, 0x03], [0x0c, 0x13, 0x16].contains(tag),
                   let value = try? item.node(tag), value.count <= 256,
                   let s = String(bytes: value, encoding: .utf8) { return s }
            }
        }
        return nil
    }
}

struct SignatureSummary: Codable {
    let format: String
    let architecture: String
    let signaturePresent: Bool
    let signatureBytes: Int?
    let xmlEntitlementKeys: [String]?
    let derEntitlementsPresent: Bool?
    let executableSHA256: String?
    let verification: String
    var codeDirectory: CodeDirectorySummary? = nil
    var alternateCodeDirectories: [CodeDirectorySummary]? = nil
    var alternateDirectoryFailures: Int? = nil
    var executableCMSInventory: CMSCertificateInventory? = nil
    var executableCMSInventoryStatus: String? = nil
    var matchedDeveloperCertificateChecks: [CertificateSummary]? = nil
    var entitlementValueComparison: [EntitlementValueComparison]? = nil
    var preSignatureSHA256: String? = nil
    var preSignatureByteCount: Int? = nil
    var signatureRegionSHA256: String? = nil
    var trailingByteCount: Int? = nil
    var derEntitlementInspection: DEREntitlementInspection? = nil
    var cmsCheck: CMSCheck? = nil
}

struct EntitlementValueComparison: Codable {
    let key: String
    let status: String
}

// Exact property-list value comparison, not a provisioning authorization decision.
// No wildcard expansion or raw entitlement values are exported.
enum EntitlementValueInspector {
    static func compare(profile: [String: Any], executable: [String: Any]) -> [EntitlementValueComparison] {
        Set(profile.keys).union(executable.keys).sorted().map { key in
            let status: String
            if let a = profile[key], let b = executable[key] {
                status = equal(a, b, depth: 0).map { $0 ? "Exact match" : "Different" } ?? "Not evaluated"
            } else { status = profile[key] == nil ? "Executable only" : "Profile only" }
            return EntitlementValueComparison(key: key, status: status)
        }
    }
    private static func equal(_ a: Any, _ b: Any, depth: Int) -> Bool? {
        guard depth < 32 else { return nil }
        if let a = a as? [String: Any], let b = b as? [String: Any] {
            guard Set(a.keys) == Set(b.keys) else { return false }
            var unknown = false
            for key in a.keys {
                guard let left = a[key], let right = b[key] else { return nil }
                if let result = equal(left, right, depth: depth + 1) { if !result { return false } } else { unknown = true }
            }
            return unknown ? nil : true
        }
        if let a = a as? [Any], let b = b as? [Any] {
            guard a.count == b.count else { return false }
            var unknown = false
            for (left, right) in zip(a, b) {
                if let result = equal(left, right, depth: depth + 1) { if !result { return false } } else { unknown = true }
            }
            return unknown ? nil : true
        }
        if let a = a as? NSNumber, let b = b as? NSNumber {
            let aBool = CFGetTypeID(a) == CFBooleanGetTypeID()
            let bBool = CFGetTypeID(b) == CFBooleanGetTypeID()
            guard aBool == bBool else { return false }
            return a.isEqual(to: b)
        }
        if let a = a as? String, let b = b as? String { return a.utf8.elementsEqual(b.utf8) }
        if let a = a as? Data, let b = b as? Data { return a == b }
        if let a = a as? Date, let b = b as? Date { return a == b }
        return false
    }
}

struct CodeDirectorySummary: Codable {
    let formatVersion: String
    let hashAlgorithm: String
    let codeSlotCount: Int
    let signedByteCount: UInt64
    let pageSizeBytes: Int?
    let matchingCodeSlots: Int?
    let integrityStatus: String
    let cmsContainerPresent: Bool
    var containerSlot: UInt32? = nil
    var entitlementSlotChecks: [EntitlementSlotCheck]? = nil
}

struct EntitlementSlotCheck: Codable {
    let slot: Int
    let status: String
}

// This is a consistency check of the primary CodeDirectory against on-disk bytes,
// not CMS verification, trust evaluation or a replacement for iOS policy.
enum CodeDirectoryInspector {
    static func inspect(_ directory: Data, executable: Data, signatureStart: Int, cmsPresent: Bool, containerSlot: UInt32 = 0, entitlementBlobs: [Int: Data] = [:]) throws -> CodeDirectorySummary {
        let bytes = Array(directory)
        func word(_ i: Int) throws -> UInt32 {
            guard i >= 0, i <= bytes.count - 4 else { throw ProfileError.invalid }
            return UInt32(bytes[i]) << 24 | UInt32(bytes[i+1]) << 16 | UInt32(bytes[i+2]) << 8 | UInt32(bytes[i+3])
        }
        guard bytes.count >= 44, try word(0) == 0xfade0c02, Int(try word(4)) == bytes.count else { throw ProfileError.invalid }
        let version = try word(8)
        let hashOffset = Int(try word(16))
        let special = Int(try word(24))
        let slots = Int(try word(28))
        var limit = UInt64(try word(32))
        let hashSize = Int(bytes[36]), hashType = bytes[37], pageExponent = Int(bytes[39])
        let label = hashType == 1 ? "SHA-1" : hashType == 2 ? "SHA-256" : hashType == 3 ? "SHA-256 (truncated)" : hashType == 4 ? "SHA-384" : "Unsupported"
        let page = pageExponent > 0 && pageExponent <= 20 ? 1 << pageExponent : nil
        var status = "Not evaluated: unsupported CodeDirectory layout or algorithm."
        var matching: Int? = nil
        var checks: [EntitlementSlotCheck]? = nil
        func result() -> CodeDirectorySummary {
            CodeDirectorySummary(formatVersion: String(format: "0x%05x", version), hashAlgorithm: label, codeSlotCount: slots, signedByteCount: limit, pageSizeBytes: page, matchingCodeSlots: matching, integrityStatus: status, cmsContainerPresent: cmsPresent, containerSlot: containerSlot, entitlementSlotChecks: checks)
        }
        // Conservative support for known layouts with contiguous code slots.
        guard version >= 0x20001, version <= 0x20600 else { return result() }
        let minimum = version >= 0x20600 ? 108 : version >= 0x20500 ? 96 : version >= 0x20400 ? 88 : version >= 0x20300 ? 64 : version >= 0x20200 ? 52 : version >= 0x20100 ? 48 : 44
        guard bytes.count >= minimum else { throw ProfileError.invalid }
        if version >= 0x20100, try word(44) != 0 { status = "Not evaluated: scattered code slots."; return result() }
        if version >= 0x20300 {
            let extended = UInt64(try word(56)) << 32 | UInt64(try word(60))
            if extended != 0 { limit = extended }
        }
        guard signatureStart >= 0, signatureStart <= executable.count,
              limit > 0, limit <= UInt64(signatureStart), slots > 0, slots <= 131072,
              hashSize > 0, hashSize <= 64, hashOffset >= minimum, hashOffset <= bytes.count,
              special <= (hashOffset-minimum)/hashSize, slots <= (bytes.count-hashOffset)/hashSize else { throw ProfileError.invalid }
        guard let page = page else { status = "Not evaluated: unpaged or unsupported page size."; return result() }
        let size = Int(limit)
        guard slots == (size + page - 1)/page else { throw ProfileError.invalid }
        guard (hashType == 1 && hashSize == 20) || (hashType == 2 && hashSize == 32) || (hashType == 3 && hashSize == 20) || (hashType == 4 && hashSize == 48) else { return result() }
        #if canImport(CryptoKit)
        func digest<D: DataProtocol>(_ input: D) -> [UInt8] {
            switch hashType {
            case 1: return Array(Insecure.SHA1.hash(data: input))
            case 4: return Array(SHA384.hash(data: input))
            default: return Array(SHA256.hash(data: input).prefix(hashSize))
            }
        }
        var matches = 0
        for index in 0..<slots {
            let start = index * page, end = min(start + page, size)
            let payload = executable[(executable.startIndex+start)..<(executable.startIndex+end)]
            let actual = digest(payload)
            let expected = hashOffset + index * hashSize
            if actual.elementsEqual(bytes[expected..<(expected+hashSize)]) { matches += 1 }
        }
        matching = matches
        checks = [5, 7].map { slot in
            guard slot <= special else {
                return EntitlementSlotCheck(slot: slot, status: entitlementBlobs[slot] == nil ? "Not declared" : "Blob present; no declared hash slot")
            }
            let offset = hashOffset - slot * hashSize
            let expected = bytes[offset..<(offset + hashSize)]
            guard let blob = entitlementBlobs[slot] else {
                return EntitlementSlotCheck(slot: slot, status: expected.allSatisfy { $0 == 0 } ? "Not present; zero hash" : "Not evaluated: referenced blob unavailable")
            }
            return EntitlementSlotCheck(slot: slot, status: digest(blob).elementsEqual(expected) ? "Matches" : "Mismatch")
        }
        if matches != slots { status = "Code page hash mismatch in this CodeDirectory." }
        else if size != signatureStart { status = "All declared code page hashes match; coverage ends before signature." }
        else { status = "All declared code page hashes match this CodeDirectory." }
        #else
        status = "Not evaluated: hash implementation unavailable."
        #endif
        return result()
    }
}

struct DEREntitlementInspection: Codable {
    let status: String
    let keys: [String]?
    let xmlComparison: [EntitlementValueComparison]?
}

enum DEREntitlementInspector {
    // Bounded, read-only subset of DER property-list encoding. Never exports values.
    static func decode(_ data: Data) throws -> [String: Any] {
        guard data.count <= 1024 * 1024 else { throw ProfileError.tooLarge }
        var reader = DERReader(bytes: Array(data))
        var budget = 8192
        let value: Any
        if reader.bytes.first == 0x70 {
            var body = DERReader(bytes: try reader.node(0x70))
            guard try body.node(0x02) == [1] else { throw ProfileError.invalid }
            value = try decodeValue(&body, depth: 0, budget: &budget)
            guard body.offset == body.bytes.count else { throw ProfileError.invalid }
        } else {
            value = try decodeValue(&reader, depth: 0, budget: &budget)
        }
        guard reader.offset == reader.bytes.count, let dictionary = value as? [String: Any] else { throw ProfileError.invalid }
        return dictionary
    }
    private static func decodeValue(_ reader: inout DERReader, depth: Int, budget: inout Int) throws -> Any {
        guard depth < 32, budget > 0, reader.offset < reader.bytes.count else { throw ProfileError.invalid }
        budget -= 1
        let tag = reader.bytes[reader.offset]
        let bytes = try reader.node(tag)
        switch tag {
        case 0x01:
            guard bytes == [0] || bytes == [255] else { throw ProfileError.invalid }
            return bytes[0] != 0
        case 0x02:
            guard (1...8).contains(bytes.count) else { throw ProfileError.invalid }
            if bytes.count > 1 {
                guard !(bytes[0] == 0 && bytes[1] & 0x80 == 0),
                      !(bytes[0] == 255 && bytes[1] & 0x80 != 0) else { throw ProfileError.invalid }
            }
            var value: UInt64 = bytes[0] & 0x80 == 0 ? 0 : UInt64.max
            for byte in bytes { value = (value << 8) | UInt64(byte) }
            return Int64(bitPattern: value)
        case 0x0c:
            guard let value = String(bytes: bytes, encoding: .utf8) else { throw ProfileError.invalid }
            return value
        case 0x04: return Data(bytes)
        case 0x30:
            var child = DERReader(bytes: bytes)
            var array: [Any] = []
            while child.offset < child.bytes.count {
                array.append(try decodeValue(&child, depth: depth + 1, budget: &budget))
            }
            return array
        case 0xb0:
            var child = DERReader(bytes: bytes)
            var dict: [String: Any] = [:]
            while child.offset < child.bytes.count {
                var pair = DERReader(bytes: try child.node(0x30))
                let keyBytes = try pair.node(0x0c)
                guard !keyBytes.isEmpty, keyBytes.count <= 1024,
                      let key = String(bytes: keyBytes, encoding: .utf8), dict[key] == nil else { throw ProfileError.invalid }
                dict[key] = try decodeValue(&pair, depth: depth + 1, budget: &budget)
                guard pair.offset == pair.bytes.count else { throw ProfileError.invalid }
            }
            return dict
        default: throw ProfileError.invalid
        }
    }
    static func inspect(_ data: Data, xml: [String: Any]?) -> DEREntitlementInspection {
        do {
            let decoded = try decode(data)
            let comparison = xml.map { EntitlementValueInspector.compare(profile: $0, executable: decoded).map { result in
                EntitlementValueComparison(key: result.key, status: result.status == "Profile only" ? "XML only" : result.status == "Executable only" ? "DER only" : result.status)
            } }
            return DEREntitlementInspection(status: "Supported DER dictionary decoded; not authenticated", keys: decoded.keys.sorted(), xmlComparison: comparison)
        } catch {
            return DEREntitlementInspection(status: "Unsupported or malformed DER dictionary; not evaluated", keys: nil, xmlComparison: nil)
        }
    }
}

enum ExecutableInspector {
    // Only the installed application's own, thin 64-bit Mach-O is inspected.
    // No executable is run, changed, or loaded from an imported file.
    static let maxBytes = 64 * 1024 * 1024
    static func inspect(_ data: Data, developerCertificateFingerprints: Set<String> = [], profileEntitlements: [String: Any]? = nil) throws -> SignatureSummary {
        guard data.count <= maxBytes else { throw ProfileError.tooLarge }
        func u32(_ offset: Int, big: Bool = false) throws -> UInt32 {
            guard offset >= 0, offset <= data.count - 4 else { throw ProfileError.invalid }
            let start = data.startIndex + offset
            let b = (0..<4).map { UInt32(data[start + $0]) }
            return big ? (b[0]<<24 | b[1]<<16 | b[2]<<8 | b[3]) : (b[3]<<24 | b[2]<<16 | b[1]<<8 | b[0])
        }
        guard data.count >= 32, try u32(0) == 0xfeedfacf else { throw ProfileError.invalid }
        let cpu = try u32(4)
        let arch = cpu == 0x0100000c ? "arm64 family" : cpu == 0x01000007 ? "x86_64" : "Unknown"
        let count = Int(try u32(16)), size = Int(try u32(20))
        guard count <= 4096, size <= data.count - 32, count <= size / 8 else { throw ProfileError.invalid }
        var pos = 32, range: Range<Int>?
        for _ in 0..<count {
            guard pos <= 32 + size - 8 else { throw ProfileError.invalid }
            let cmd = try u32(pos), len = Int(try u32(pos + 4))
            guard len >= 8, len % 8 == 0, len <= 32 + size - pos else { throw ProfileError.invalid }
            if cmd == 0x1d {
                guard len >= 16, range == nil else { throw ProfileError.invalid }
                let start = Int(try u32(pos+8)), length = Int(try u32(pos+12))
                guard start >= 32 + size, start <= data.count, length >= 12, length <= data.count - start else { throw ProfileError.invalid }
                range = start..<(start + length)
            }
            pos += len
        }
        guard pos == 32 + size else { throw ProfileError.invalid }
        var keys: [String]? = nil, der: Bool? = nil
        var primaryDirectory: Data? = nil
        var alternateDirectories: [(UInt32, Data)] = []
        var entitlementBlobs: [Int: Data] = [:]
        var alternateSummaries: [CodeDirectorySummary] = []
        var alternateFailures = 0
        var cmsPresent = false
        var executableCMSInventory: CMSCertificateInventory? = nil
        var cmsInventoryStatus: String? = nil
        var matchedDeveloperChecks: [CertificateSummary]? = nil
        var valueComparison: [EntitlementValueComparison]? = nil
        var xmlValues: [String: Any]? = nil
        var derInspection: DEREntitlementInspection? = nil
        var cmsPayload: Data? = nil
        var cmsCheck: CMSCheck? = nil
        var directorySummary: CodeDirectorySummary? = nil
        if let r = range {
            let start = r.lowerBound
            guard try u32(start, big: true) == 0xfade0cc0 else { throw ProfileError.invalid }
            let total = Int(try u32(start+4, big: true)), slots = Int(try u32(start+8, big: true))
            guard total >= 12, total <= r.count, slots <= 256, slots <= (total-12)/8 else { throw ProfileError.invalid }
            let indexEnd = 12 + slots*8
            der = false
            var seen = Set<UInt32>()
            for i in 0..<slots {
                let slot = try u32(start+12+i*8, big: true), offset = Int(try u32(start+16+i*8, big: true))
                guard offset >= indexEnd, offset <= total - 8, seen.insert(slot).inserted else { throw ProfileError.invalid }
                let blob = start+offset, magic = try u32(blob, big: true), len = Int(try u32(blob+4, big: true))
                guard len >= 8, len <= total-offset else { throw ProfileError.invalid }
                if slot == 0 {
                    guard magic == 0xfade0c02 else { throw ProfileError.invalid }
                    primaryDirectory = Data(data[(data.startIndex+blob)..<(data.startIndex+blob+len)])
                } else if (0x1000..<0x1005).contains(slot) {
                    if magic == 0xfade0c02 {
                        alternateDirectories.append((slot, Data(data[(data.startIndex+blob)..<(data.startIndex+blob+len)])))
                    } else { alternateFailures += 1 }
                } else if slot == 0x10000 {
                    cmsPresent = magic == 0xfade0b01
                    if cmsPresent {
                        do {
                            guard len <= 8 * 1024 * 1024 + 8 else { throw ProfileError.tooLarge }
                            let payload = Data(data[(data.startIndex+blob+8)..<(data.startIndex+blob+len)])
                            cmsPayload = payload
                            var certificates: [Data] = []
                            executableCMSInventory = try ProfileInspector.detachedCMSInventory(payload) { certificate in
                                certificates.append(certificate)
                            }
                            cmsInventoryStatus = "Unverified executable CMS inventory extracted"
                            if executableCMSInventory?.status == "Unverified certificate choices inventoried",
                               !developerCertificateFingerprints.isEmpty {
                                var seenFingerprints = Set<String>()
                                var checks: [CertificateSummary] = []
                                for certificate in certificates {
                                    guard let fingerprint = CertificateInspector.inventoryMember(certificate).sha256,
                                          developerCertificateFingerprints.contains(fingerprint),
                                          seenFingerprints.insert(fingerprint).inserted else { continue }
                                    checks.append(CertificateInspector.inspect(certificate, additionalCertificates: certificates))
                                }
                                matchedDeveloperChecks = checks
                            }
                        } catch {
                            cmsInventoryStatus = "Executable CMS inventory unavailable: unsupported or malformed encoding"
                        }
                    } else { cmsInventoryStatus = "Unsupported CMS wrapper" }
                } else if slot == 5 {
                    guard magic == 0xfade7171, len <= 1024*1024 else { throw ProfileError.invalid }
                    let plist = Data(data[(data.startIndex+blob+8)..<(data.startIndex+blob+len)])
                    guard let values = try PropertyListSerialization.propertyList(from: plist, options: [], format: nil) as? [String: Any] else { throw ProfileError.invalid }
                    keys = values.keys.sorted()
                    xmlValues = values
                    if let profileEntitlements = profileEntitlements {
                        valueComparison = EntitlementValueInspector.compare(profile: profileEntitlements, executable: values)
                    }
                    entitlementBlobs[5] = Data(data[(data.startIndex+blob)..<(data.startIndex+blob+len)])
                } else if slot == 7 {
                    guard magic == 0xfade7172, len <= 1024*1024 else { throw ProfileError.invalid }; der = true
                    entitlementBlobs[7] = Data(data[(data.startIndex+blob)..<(data.startIndex+blob+len)])
                }
            }
            if let blob = entitlementBlobs[7] {
                derInspection = DEREntitlementInspector.inspect(Data(blob.dropFirst(8)), xml: xmlValues)
            }
            if let directory = primaryDirectory {
                if let payload = cmsPayload {
                    cmsCheck = CMSInspector.inspect(payload, detached: directory, allowedFingerprints: developerCertificateFingerprints)
                }
                // Keep the existing XML metadata available even if the optional
                // consistency check cannot interpret a newer directory layout.
                directorySummary = try? CodeDirectoryInspector.inspect(directory, executable: data, signatureStart: start, cmsPresent: cmsPresent, entitlementBlobs: entitlementBlobs)
            }
            for (slot, directory) in alternateDirectories.sorted(by: { $0.0 < $1.0 }) {
                if let summary = try? CodeDirectoryInspector.inspect(directory, executable: data, signatureStart: start, cmsPresent: cmsPresent, containerSlot: slot, entitlementBlobs: entitlementBlobs) {
                    alternateSummaries.append(summary)
                } else { alternateFailures += 1 }
            }
        }
        var hash: String? = nil, preSignatureHash: String? = nil, signatureRegionHash: String? = nil
        #if canImport(CryptoKit)
        hash = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        if let r = range {
            preSignatureHash = SHA256.hash(data: data.prefix(r.lowerBound)).map { String(format: "%02x", $0) }.joined()
            signatureRegionHash = SHA256.hash(data: data[(data.startIndex+r.lowerBound)..<(data.startIndex+r.upperBound)]).map { String(format: "%02x", $0) }.joined()
        }
        #endif
        return SignatureSummary(format: "Mach-O 64-bit", architecture: arch, signaturePresent: range != nil, signatureBytes: range?.count, xmlEntitlementKeys: keys, derEntitlementsPresent: der, executableSHA256: hash, verification: "Static metadata and limited CodeDirectory and entitlement blob consistency only; CMS authenticity, full signature integrity and effective runtime entitlements not verified.", codeDirectory: directorySummary, alternateCodeDirectories: range == nil ? nil : alternateSummaries, alternateDirectoryFailures: range == nil ? nil : alternateFailures, executableCMSInventory: executableCMSInventory, executableCMSInventoryStatus: cmsInventoryStatus, matchedDeveloperCertificateChecks: matchedDeveloperChecks, entitlementValueComparison: valueComparison, preSignatureSHA256: preSignatureHash, preSignatureByteCount: range?.lowerBound, signatureRegionSHA256: signatureRegionHash, trailingByteCount: range.map { data.count - $0.upperBound }, derEntitlementInspection: derInspection, cmsCheck: cmsCheck)
    }
}

struct DeviceSummary: Codable {
    let hardwareModel: String
    let osBuildDescription: String
    let architecture: String
    let physicalMemoryBytes: UInt64
}

struct DiagnosticReport: Codable, Identifiable {
    let schemaVersion: Int
    let capturedAt: Date
    let osVersion: String
    let model: String
    let bundleIdentifier: String
    let version: String
    let profile: ProfileSummary?
    let profileStatus: String
    let device: DeviceSummary?
    let signature: SignatureSummary?
    let signatureStatus: String?
    var persistenceMarker: String? = nil
    var persistenceMarkerCreatedAt: Date? = nil
    var lifecycle: LifecycleReport? = nil
    var renewalComparison: RenewalEvidence? = nil
    var signingHealth: SigningHealth? = nil
    var reminderStatus: ReminderStatus? = nil
    var id: String { "\(capturedAt.timeIntervalSince1970)|\(bundleIdentifier)|\(version)|\(profile?.source ?? "none")" }
}

struct LifecycleSample: Codable, Identifiable {
    let label: String
    let evaluatedAt: Date
    let secondsRemaining: Double
    let state: String
    var id: String { label }
}

struct LifecycleReport: Codable {
    let actual: LifecycleSample
    let simulated: [LifecycleSample]
    let validitySeconds: Double?
    let note: String
}

enum LifecycleInspector {
    static func sample(_ label: String, at date: Date, issued: Date?, expiry: Date) -> LifecycleSample {
        let remaining = expiry.timeIntervalSince(date)
        let state: String
        if let issued = issued, date < issued { state = "Before issuance" }
        else if remaining <= 0 { state = "Expired by profile date" }
        else if remaining <= 2 * 3600 { state = "Expires within 2 hours" }
        else if remaining <= 24 * 3600 { state = "Expires within 24 hours" }
        else if remaining <= 48 * 3600 { state = "Expires within 48 hours" }
        else { state = "Within profile dates" }
        return LifecycleSample(label: label, evaluatedAt: date, secondsRemaining: remaining, state: state)
    }
    static func inspect(_ profile: ProfileSummary?, at now: Date) -> LifecycleReport? {
        guard let p = profile, let expiry = p.expiration,
              expiry.timeIntervalSince1970.isFinite, now.timeIntervalSince1970.isFinite else { return nil }
        let duration = p.creation.map { expiry.timeIntervalSince($0) }
        guard duration.map({ $0.isFinite && $0 >= 0 }) ?? true else { return nil }
        let points: [(String, Double)] = [("48 hours before", -172800), ("24 hours before", -86400), ("2 hours before", -7200), ("One second before", -1), ("At expiration", 0), ("One second after", 1), ("One day after", 86400)]
        return LifecycleReport(actual: sample("Device clock", at: now, issued: p.creation, expiry: expiry),
            simulated: points.map { sample($0.0, at: expiry.addingTimeInterval($0.1), issued: p.creation, expiry: expiry) },
            validitySeconds: duration, note: "Metadata date arithmetic only. Simulated dates are never passed to system trust or signing APIs; no clock, authorization or profile is changed.")
    }
}

struct RenewalEvidence: Codable {
    let baselineCapturedAt: Date
    let baselineVersion: String
    let sameVersion: Bool
    let profileFingerprintChanged: Bool?
    let profileUUIDChanged: Bool?
    let expirationExtensionSeconds: Double?
    let certificateFingerprintsUnchanged: Bool?
    let preSignatureRegionUnchanged: Bool?
    let signatureRegionChanged: Bool?
    let persistenceMarkerUnchanged: Bool?
    let note: String
}

enum RenewalInspector {
    static func compare(current: DiagnosticReport, history: [DiagnosticReport]) -> RenewalEvidence? {
        guard let currentProfile = current.profile, currentProfile.source == "SignLab embedded profile",
              let hash = currentProfile.profileSHA256 else { return nil }
        let eligible = history.filter {
            $0.capturedAt < current.capturedAt && $0.bundleIdentifier == current.bundleIdentifier &&
            $0.device?.hardwareModel == current.device?.hardwareModel &&
            $0.profile?.source == currentProfile.source &&
            $0.profile?.profileSHA256 != nil && $0.profile?.profileSHA256 != hash
        }.sorted { $0.capturedAt > $1.capturedAt }
        guard let old = eligible.first(where: { $0.version == current.version }) ?? eligible.first,
              let oldProfile = old.profile else { return nil }
        func equal<T: Equatable>(_ a: T?, _ b: T?) -> Bool? {
            guard let a = a, let b = b else { return nil }; return a == b
        }
        func changed<T: Equatable>(_ a: T?, _ b: T?) -> Bool? { equal(a, b).map { !$0 } }
        func hashes(_ p: ProfileSummary) -> [String]? {
            guard let certs = p.certificates, !certs.isEmpty,
                  certs.count == p.certificateCount else { return nil }
            let values = certs.compactMap(\.sha256)
            return values.count == certs.count ? values.sorted() : nil
        }
        let extensionSeconds = oldProfile.expiration.flatMap { before in currentProfile.expiration.map { $0.timeIntervalSince(before) } }
        let regionSame: Bool? = {
            guard old.signature?.trailingByteCount == 0, current.signature?.trailingByteCount == 0,
                  let a = old.signature?.preSignatureByteCount, let b = current.signature?.preSignatureByteCount,
                  let sameHash = equal(old.signature?.preSignatureSHA256, current.signature?.preSignatureSHA256) else { return nil }
            return a == b && sameHash
        }()
        return RenewalEvidence(baselineCapturedAt: old.capturedAt, baselineVersion: old.version, sameVersion: old.version == current.version,
            profileFingerprintChanged: changed(oldProfile.profileSHA256, currentProfile.profileSHA256),
            profileUUIDChanged: changed(oldProfile.profileUUID, currentProfile.profileUUID),
            expirationExtensionSeconds: extensionSeconds, certificateFingerprintsUnchanged: equal(hashes(oldProfile), hashes(currentProfile)),
            preSignatureRegionUnchanged: regionSame, signatureRegionChanged: changed(old.signature?.signatureRegionSHA256, current.signature?.signatureRegionSHA256),
            persistenceMarkerUnchanged: equal(old.persistenceMarker, current.persistenceMarker),
            note: "Comparison of saved report metadata. Same version does not prove the original IPA was identical; imported reports are not authenticated.")
    }
}

struct ReminderPoint: Codable, Identifiable {
    let hoursBefore: Int
    let scheduledAt: Date
    var id: String { "SignLab.expiry." + String(hoursBefore) }
}

struct ReminderStatus: Codable {
    let enabled: Bool
    let status: String
    let scheduled: [ReminderPoint]
}

enum ReminderPlanner {
    static let hours = [48, 24, 2]
    static let identifiers = hours.map { "SignLab.expiry." + String($0) }
    static func plan(_ profile: ProfileSummary?, at now: Date) -> [ReminderPoint] {
        guard let p = profile, p.source == "SignLab embedded profile",
              let expiry = p.expiration, expiry.timeIntervalSince1970.isFinite,
              now.timeIntervalSince1970.isFinite else { return [] }
        return hours.compactMap { hour in
            let date = expiry.addingTimeInterval(-Double(hour * 3600))
            return date > now ? ReminderPoint(hoursBefore: hour, scheduledAt: date) : nil
        }
    }
}

struct SigningHealth: Codable {
    let profileDateStatus: String
    let matchedCertificateTrust: String
    let codePageConsistency: String
    let entitlementValueConsistency: String
    let persistenceMarkerPresent: Bool
    let note: String
}

enum SigningHealthInspector {
    static func inspect(_ report: DiagnosticReport) -> SigningHealth? {
        guard report.profile?.source == "SignLab embedded profile" else { return nil }
        let signature = report.signature
        let dirs = [signature?.codeDirectory].compactMap { $0 } + (signature?.alternateCodeDirectories ?? [])
        let pageStatus: String
        if dirs.isEmpty { pageStatus = "Unavailable" }
        else if dirs.contains(where: { dir in dir.matchingCodeSlots.map { $0 != dir.codeSlotCount } ?? false }) { pageStatus = "Mismatch" }
        else if dirs.contains(where: { $0.matchingCodeSlots == nil || $0.codeSlotCount == 0 }) || signature?.codeDirectory == nil || signature?.alternateDirectoryFailures != 0 { pageStatus = "Incomplete" }
        else { pageStatus = "All evaluated code pages match" }
        let checks = signature?.matchedDeveloperCertificateChecks ?? []
        let trust = checks.isEmpty ? "Unavailable" : checks.allSatisfy { $0.offlineChain?.trusted == true } ? "Trusted by local basic X.509 policy" : "Not established for every matched certificate"
        let values = signature?.entitlementValueComparison ?? []
        let entitlement = values.isEmpty ? "Unavailable" : values.allSatisfy { $0.status == "Exact match" } ? "All compared XML values match" : "Differences or unavailable values"
        return SigningHealth(profileDateStatus: LifecycleInspector.inspect(report.profile, at: report.capturedAt)?.actual.state ?? "Unavailable",
            matchedCertificateTrust: trust, codePageConsistency: pageStatus, entitlementValueConsistency: entitlement,
            persistenceMarkerPresent: !(report.persistenceMarker ?? "").isEmpty,
            note: "Independent read-only checks, not an iOS launch authorization verdict. CMS authenticity and effective runtime entitlements are not verified.")
    }
}

struct ResearchChange: Identifiable {
    let field: String
    let before: String
    let after: String
    var id: String { field }
    var changed: Bool { before != after && before != "Unavailable" && after != "Unavailable" }
}

enum ResearchComparison {
    static func compare(_ old: DiagnosticReport, _ new: DiagnosticReport) -> [ResearchChange] {
        let f = ISO8601DateFormatter()
        func date(_ value: Date?) -> String { value.map { f.string(from: $0) } ?? "Unavailable" }
        func value<T>(_ v: T?) -> String { v.map { String(describing: $0) } ?? "Unavailable" }
        func list(_ v: [String]?) -> String { v.map { $0.sorted().joined(separator: ", ") } ?? "Unavailable" }
        func certificates(_ r: DiagnosticReport) -> String { list(r.profile?.certificates?.compactMap(\.sha256)) }
        return [
            .init(field: "Bundle identifier", before: old.bundleIdentifier, after: new.bundleIdentifier),
            .init(field: "iOS version", before: old.osVersion, after: new.osVersion),
            .init(field: "SignLab version", before: old.version, after: new.version),
            .init(field: "Profile source", before: value(old.profile?.source), after: value(new.profile?.source)),
            .init(field: "Profile UUID", before: value(old.profile?.profileUUID), after: value(new.profile?.profileUUID)),
            .init(field: "Issued", before: date(old.profile?.creation), after: date(new.profile?.creation)),
            .init(field: "Expires", before: date(old.profile?.expiration), after: date(new.profile?.expiration)),
            .init(field: "Certificate count", before: value(old.profile?.certificateCount), after: value(new.profile?.certificateCount)),
            .init(field: "Certificate fingerprints", before: certificates(old), after: certificates(new)),
            .init(field: "Authorized device count", before: value(old.profile?.deviceCount), after: value(new.profile?.deviceCount)),
            .init(field: "Profile entitlement keys", before: list(old.profile?.entitlementKeys), after: list(new.profile?.entitlementKeys)),
            .init(field: "Signed XML entitlement keys", before: list(old.signature?.xmlEntitlementKeys), after: list(new.signature?.xmlEntitlementKeys)),
            .init(field: "Executable SHA-256", before: value(old.signature?.executableSHA256), after: value(new.signature?.executableSHA256)),
            .init(field: "Pre-signature bytes SHA-256", before: value(old.signature?.preSignatureSHA256), after: value(new.signature?.preSignatureSHA256)),
            .init(field: "Pre-signature byte count", before: value(old.signature?.preSignatureByteCount), after: value(new.signature?.preSignatureByteCount)),
            .init(field: "Signature region SHA-256", before: value(old.signature?.signatureRegionSHA256), after: value(new.signature?.signatureRegionSHA256)),
            .init(field: "Trailing byte count", before: value(old.signature?.trailingByteCount), after: value(new.signature?.trailingByteCount)),
            .init(field: "Primary code-page consistency", before: value(old.signature?.codeDirectory?.integrityStatus), after: value(new.signature?.codeDirectory?.integrityStatus)),
            .init(field: "Profile file SHA-256", before: value(old.profile?.profileSHA256), after: value(new.profile?.profileSHA256)),
            .init(field: "Local persistence marker", before: value(old.persistenceMarker), after: value(new.persistenceMarker)),
            .init(field: "Marker creation", before: date(old.persistenceMarkerCreatedAt), after: date(new.persistenceMarkerCreatedAt))
        ]
    }
}

enum ResearchStore {
    static let maxReportBytes = 1024 * 1024
    static let maxReports = 30
    static func encoder() -> JSONEncoder {
        let e = JSONEncoder(); e.dateEncodingStrategy = .iso8601; e.outputFormatting = [.prettyPrinted, .sortedKeys]; return e
    }
    static func decoder() -> JSONDecoder {
        let d = JSONDecoder(); d.dateDecodingStrategy = .iso8601; return d
    }
    static func importReport(_ data: Data) throws -> DiagnosticReport {
        guard data.count <= maxReportBytes else { throw ProfileError.tooLarge }
        let r = try decoder().decode(DiagnosticReport.self, from: data)
        guard (1...14).contains(r.schemaVersion), r.capturedAt.timeIntervalSince1970.isFinite else { throw ProfileError.invalid }
        return r
    }
    static func adding(_ r: DiagnosticReport, to existing: [DiagnosticReport]) -> [DiagnosticReport] {
        Array(([r] + existing.filter { $0.id != r.id }).sorted { $0.capturedAt > $1.capturedAt }.prefix(maxReports))
    }
    static func fileURL() throws -> URL {
        let dir = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        return dir.appendingPathComponent("SignLabResearch-v2.json")
    }
    static func load() throws -> [DiagnosticReport] {
        let url = try fileURL()
        guard FileManager.default.fileExists(atPath: url.path) else { return [] }
        let data = try boundedRead(url, limit: maxReports * maxReportBytes)
        return Array(try decoder().decode([DiagnosticReport].self, from: data).prefix(maxReports))
    }
    static func save(_ reports: [DiagnosticReport]) throws {
        let data = try encoder().encode(Array(reports.prefix(maxReports)))
        guard data.count <= maxReports * maxReportBytes else { throw ProfileError.tooLarge }
        try data.write(to: fileURL(), options: .atomic)
    }
    static func boundedRead(_ url: URL, limit: Int) throws -> Data {
        let handle = try FileHandle(forReadingFrom: url); defer { try? handle.close() }
        let data = try handle.read(upToCount: limit + 1) ?? Data()
        guard data.count <= limit else { throw ProfileError.tooLarge }
        return data
    }
}
