import Foundation
func tlv(_ tag: UInt8, _ payload: [UInt8]) -> [UInt8] {
    let n = payload.count
    if n < 128 { return [tag, UInt8(n)] + payload }
    var len = [UInt8](); var x = n
    while x > 0 { len.insert(UInt8(x & 255), at: 0); x >>= 8 }
    return [tag, 128 + UInt8(len.count)] + len + payload
}
let oid: [UInt8] = [0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x07]
let expiry = Date(timeIntervalSince1970: 1900000000)
let plist = try PropertyListSerialization.data(fromPropertyList: ["Name":"Test", "ExpirationDate":expiry, "Entitlements":["application-identifier":"TEAM.example.signlab","get-task-allow":true], "ProvisionedDevices":["PRIVATE-UDID"]], format: .xml, options: 0)
let enc = tlv(0x30, tlv(0x06, oid + [1]) + tlv(0xa0, tlv(0x04, Array(plist))))
let cms = Data(tlv(0x30, tlv(0x06, oid + [2]) + tlv(0xa0, tlv(0x30, tlv(0x02, [1]) + tlv(0x31, []) + enc + tlv(0x31, [])))))
let p = try ProfileInspector.inspect(cms, source: "test")
precondition(p.expiration == expiry && p.appIdentifier == "example.signlab" && p.deviceCount == 1 && p.developmentDebugging == true)
let json = String(decoding: try JSONEncoder().encode(p), as: UTF8.self)
precondition(!json.contains("PRIVATE-UDID") && !json.contains("TEAM."))
for invalid in [Data(), Data([0x30,0x80,0,0]), Data(cms.dropLast()), Data(repeating: 0, count: 8 * 1024 * 1024 + 1)] {
    do { _ = try ProfileInspector.inspect(invalid, source: "bad"); fatalError("Accepted malformed input") } catch { }
}
print("Profile extraction, privacy and malformed input tests passed.")

// Synthetic certificate metadata fixture; it is deliberately not a trusted certificate.
let name = tlv(0x30, tlv(0x31, tlv(0x30, tlv(0x06, [0x55,0x04,0x03]) + tlv(0x0c, Array("Test Issuer".utf8)))))
let dates = tlv(0x30, tlv(0x17, Array("261203000000Z".utf8)) + tlv(0x18, Array("20271203000000Z".utf8)))
let fakeCert = Data(tlv(0x30, tlv(0x30, tlv(0x02, [1]) + tlv(0x30, []) + name + dates)))
let c = try CertificateInspector.metadata(fakeCert)
precondition(c.2 == "Test Issuer" && c.1.timeIntervalSince(c.0) == 365*86400)
precondition(CertificateInspector.inspect(Data([0])).notAfter == nil)

func word(_ v: UInt32, big: Bool = false) -> [UInt8] {
    let a = (0..<4).map { UInt8(truncatingIfNeeded: v >> ($0 * 8)) }
    return big ? Array(a.reversed()) : a
}
func words(_ v: [UInt32], big: Bool = false) -> [UInt8] { v.flatMap { word($0, big: big) } }
let xml = try PropertyListSerialization.data(fromPropertyList: ["get-task-allow": true, "application-identifier":"PRIVATE.VALUE"], format: .xml, options: 0)
let blob = words([0xfade7171, UInt32(xml.count + 8)], big: true) + Array(xml)
let superblob = words([0xfade0cc0, UInt32(20 + blob.count), 1, 5, 20], big: true) + blob
let header = words([0xfeedfacf, 0x0100000c, 0, 2, 1, 16, 0, 0])
let executable = Data(header + words([0x1d, 16, 48, UInt32(superblob.count)]) + superblob)
let signature = try ExecutableInspector.inspect(executable)
precondition(signature.signaturePresent && signature.xmlEntitlementKeys == ["application-identifier", "get-task-allow"] && signature.derEntitlementsPresent == false)
let signatureJSON = String(decoding: try JSONEncoder().encode(signature), as: UTF8.self)
precondition(!signatureJSON.contains("PRIVATE.VALUE"))
for invalid in [Data(), Data(executable.dropLast()), Data(header + words([0x1d, 16, UInt32.max, 100])), Data(header + words([0x1d, 0, 48, 12]))] {
    do { _ = try ExecutableInspector.inspect(invalid); fatalError("Accepted malformed executable") } catch { }
}
let unsigned = try ExecutableInspector.inspect(Data(words([0xfeedfacf, 0x0100000c, 0, 2, 0, 0, 0, 0])))
precondition(!unsigned.signaturePresent && unsigned.xmlEntitlementKeys == nil)
let baseline = Data("""
{"schemaVersion":1,"capturedAt":"2026-12-04T02:16:10Z","model":"iPhone","osVersion":"27.2.1","bundleIdentifier":"example.signlab","version":"0.0.1","profileStatus":"Metadata only","profile":{"certificateCount":1,"deviceCount":1,"entitlementKeys":["get-task-allow"],"source":"SignLab embedded profile","verification":"Metadata only","expiration":"2026-12-11T02:15:08Z"}}
""".utf8)
let old = try ResearchStore.importReport(baseline)
precondition(old.profile?.certificateCount == 1 && old.profile?.certificates == nil && old.signature == nil)
let new = DiagnosticReport(schemaVersion: 2, capturedAt: old.capturedAt.addingTimeInterval(60), osVersion: old.osVersion, model: old.model, bundleIdentifier: old.bundleIdentifier, version: "0.0.2", profile: p, profileStatus: "Test", device: nil, signature: signature, signatureStatus: "Test")
let changes = ResearchComparison.compare(old, new)
precondition(changes.first { $0.field == "SignLab version" }?.changed == true)
precondition(changes.first { $0.field == "Signed XML entitlement keys" }?.changed == false)
precondition(ResearchStore.adding(old, to: [old]).count == 1)
let roundTrip = try ResearchStore.importReport(ResearchStore.encoder().encode(new))
precondition(roundTrip.signature?.xmlEntitlementKeys == signature.xmlEntitlementKeys)
if CommandLine.arguments.count > 1 {
    let actual = try ResearchStore.importReport(Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1])))
    precondition(actual.schemaVersion == 1 && actual.version == "0.0.1")
    print("Actual 0.0.1 baseline import passed (not bundled).")
}
if CommandLine.arguments.count > 2 {
    let actualCertificate = try CertificateInspector.metadata(Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[2])))
    precondition(actualCertificate.2 == "SignLab Test CA" && actualCertificate.1 > actualCertificate.0)
    print("Real X.509 certificate metadata passed.")
}
print("Certificate metadata, Mach-O metadata, malformed input, baseline import, comparison and report round-trip tests passed.")


#if canImport(CryptoKit)
import CryptoKit
let sampleCode = Data(repeating: 0x42, count: 4097)
let firstPage = SHA256.hash(data: sampleCode.prefix(4096))
let finalPage = SHA256.hash(data: sampleCode.suffix(1))
var directory = Data(words([0xfade0c02, 108, 0x20001, 0, 44, 0, 0, 2, 4097], big: true))
directory.append(contentsOf: [32, 2, 0, 12])
directory.append(contentsOf: words([0], big: true))
directory.append(contentsOf: firstPage)
directory.append(contentsOf: finalPage)
let goodDirectory = try CodeDirectoryInspector.inspect(directory, executable: sampleCode, signatureStart: sampleCode.count, cmsPresent: false)
precondition(goodDirectory.matchingCodeSlots == 2 && goodDirectory.codeSlotCount == 2)
var corruptedCode = sampleCode
corruptedCode[0] = 0
let mismatch = try CodeDirectoryInspector.inspect(directory, executable: corruptedCode, signatureStart: corruptedCode.count, cmsPresent: false)
precondition(mismatch.matchingCodeSlots == 1)
do {
    _ = try CodeDirectoryInspector.inspect(Data(directory.dropLast()), executable: sampleCode, signatureStart: sampleCode.count, cmsPresent: false)
    fatalError("Accepted truncated CodeDirectory")
} catch { }
precondition(p.profileSHA256?.count == 64)
print("CodeDirectory consistency, mismatch and bounds tests passed.")
#endif
var experiment = DiagnosticReport(schemaVersion: 3, capturedAt: new.capturedAt, osVersion: new.osVersion, model: new.model, bundleIdentifier: new.bundleIdentifier, version: "0.0.3", profile: new.profile, profileStatus: new.profileStatus, device: new.device, signature: new.signature, signatureStatus: new.signatureStatus)
experiment.persistenceMarker = "synthetic-local-test"
experiment.persistenceMarkerCreatedAt = expiry
let experimentRoundTrip = try ResearchStore.importReport(ResearchStore.encoder().encode(experiment))
precondition(experimentRoundTrip.persistenceMarker == experiment.persistenceMarker && experimentRoundTrip.persistenceMarkerCreatedAt == expiry)
precondition(roundTrip.persistenceMarker == nil && old.persistenceMarker == nil)
print("Schema 3 persistence and previous report compatibility tests passed.")


#if canImport(CryptoKit)
// Synthetic metadata fixture, not a trusted signature.
let legacyHeaderBytes = 44
let legacyHashBytes = 20
let legacySpecialCount = 5
let legacyCodeCount = 2
let legacyHashOffset = legacyHeaderBytes + legacySpecialCount * legacyHashBytes
let legacyLength = legacyHashOffset + legacyCodeCount * legacyHashBytes
var legacyDirectory = Data(words([0xfade0c02, UInt32(legacyLength), 0x20001, 0, UInt32(legacyHashOffset), 0, UInt32(legacySpecialCount), UInt32(legacyCodeCount), UInt32(sampleCode.count)], big: true))
legacyDirectory.append(contentsOf: [20, 1, 0, 12])
legacyDirectory.append(contentsOf: words([0], big: true))
legacyDirectory.append(contentsOf: Insecure.SHA1.hash(data: Data(blob)))
legacyDirectory.append(Data(repeating: 0, count: 80))
legacyDirectory.append(contentsOf: Insecure.SHA1.hash(data: sampleCode.prefix(4096)))
legacyDirectory.append(contentsOf: Insecure.SHA1.hash(data: sampleCode.suffix(1)))
precondition(legacyDirectory.count == legacyLength, "SHA-1 fixture length mismatch")
FileHandle.standardError.write(Data("Running SHA-1 fixture consistency checks\n".utf8))
let legacy = try CodeDirectoryInspector.inspect(legacyDirectory, executable: sampleCode, signatureStart: sampleCode.count, cmsPresent: false, containerSlot: 0x1000, entitlementBlobs: [5: Data(blob)])
precondition(legacy.matchingCodeSlots == 2 && legacy.hashAlgorithm == "SHA-1" && legacy.containerSlot == 0x1000)
precondition(legacy.entitlementSlotChecks?.first { $0.slot == 5 }?.status == "Matches")
let badLegacy = try CodeDirectoryInspector.inspect(legacyDirectory, executable: corruptedCode, signatureStart: corruptedCode.count, cmsPresent: false, entitlementBlobs: [5: Data([0])])
precondition(badLegacy.matchingCodeSlots == 1)
precondition(badLegacy.entitlementSlotChecks?.first { $0.slot == 5 }?.status == "Mismatch")
print("Legacy SHA-1 and entitlement blob consistency tests passed.")
#endif


// Inventory test uses synthetic certificate choices, not real certificates.
let bag = DERReader(bytes: tlv(0xa0, tlv(0x30, [0]) + tlv(0xa2, [])))
let inventory = ProfileInspector.certificateInventory(bag)
precondition(inventory.x509ChoiceCount == 1 && inventory.otherChoiceCount == 1)
precondition(ProfileInspector.certificateInventory(DERReader(bytes: [])).x509ChoiceCount == 0)
precondition(ProfileInspector.certificateInventory(DERReader(bytes: [0xa0, 0x03, 0x30])).status == "Partial or malformed certificate inventory")
precondition(old.profile?.cmsCertificateInventory == nil)
var diagnosticFive = DiagnosticReport(schemaVersion: 5, capturedAt: experiment.capturedAt, osVersion: experiment.osVersion, model: experiment.model, bundleIdentifier: experiment.bundleIdentifier, version: "0.0.5", profile: p, profileStatus: "test", device: nil, signature: nil, signatureStatus: nil)
diagnosticFive.persistenceMarker = experiment.persistenceMarker
let decodedFive = try ResearchStore.importReport(ResearchStore.encoder().encode(diagnosticFive))
precondition(decodedFive.schemaVersion == 5 && decodedFive.persistenceMarker == experiment.persistenceMarker)
precondition(decodedFive.profile?.cmsCertificateInventory?.status == "CertificateSet not present")
print("CMS certificate inventory and schema 5 compatibility tests passed.")


let inventorySix = ProfileInspector.certificateInventory(DERReader(bytes: tlv(0xa0, Array(fakeCert))))
precondition(inventorySix.x509ChoiceCount == 1 && inventorySix.members?.count == 1)
precondition(inventorySix.members?.first?.issuer == "Test Issuer")
#if canImport(CryptoKit)
precondition(inventorySix.members?.first?.sha256?.count == 64)
#endif
let diagnosticSix = DiagnosticReport(schemaVersion: 6, capturedAt: experiment.capturedAt, osVersion: experiment.osVersion, model: experiment.model, bundleIdentifier: experiment.bundleIdentifier, version: "0.0.6", profile: p, profileStatus: "test", device: nil, signature: nil, signatureStatus: nil)
precondition(try! ResearchStore.importReport(ResearchStore.encoder().encode(diagnosticSix)).schemaVersion == 6)
print("Bounded CMS inventory metadata and schema 6 round-trip passed.")


let detachedEnc = tlv(0x30, tlv(0x06, oid + [1]))
let detachedBody = tlv(0x02, [1]) + tlv(0x31, []) + detachedEnc + tlv(0xa0, Array(fakeCert)) + tlv(0x31, [])
let detachedCMS = Data(tlv(0x30, tlv(0x06, oid + [2]) + tlv(0xa0, tlv(0x30, detachedBody))))
let detachedInventory = try ProfileInspector.detachedCMSInventory(detachedCMS)
precondition(detachedInventory.x509ChoiceCount == 1)
precondition(detachedInventory.members?.first?.issuer == "Test Issuer")
do {
    _ = try ProfileInspector.detachedCMSInventory(Data(detachedCMS.dropLast()))
    fatalError("Accepted truncated detached CMS")
} catch { }
let cmsWrapper = words([0xfade0b01, UInt32(detachedCMS.count + 8)], big: true) + Array(detachedCMS)
let cmsSuperblob = words([0xfade0cc0, UInt32(20 + cmsWrapper.count), 1, 0x10000, 20], big: true) + cmsWrapper
let cmsExecutable = Data(header + words([0x1d, 16, 48, UInt32(cmsSuperblob.count)]) + cmsSuperblob)
let cmsSignature = try ExecutableInspector.inspect(cmsExecutable)
precondition(cmsSignature.executableCMSInventory?.x509ChoiceCount == 1)
let diagnosticSeven = DiagnosticReport(schemaVersion: 7, capturedAt: experiment.capturedAt, osVersion: experiment.osVersion, model: experiment.model, bundleIdentifier: experiment.bundleIdentifier, version: "0.0.7", profile: p, profileStatus: "test", device: nil, signature: cmsSignature, signatureStatus: "test")
let decodedSeven = try ResearchStore.importReport(ResearchStore.encoder().encode(diagnosticSeven))
precondition(decodedSeven.signature?.executableCMSInventory?.members?.first?.issuer == "Test Issuer")
print("Detached CMS inventory, executable wrapper and schema 7 round-trip tests passed.")


var capturedCerts: [Data] = []
let inventoryEight = try ProfileInspector.detachedCMSInventory(detachedCMS) { capturedCerts.append($0) }
precondition(inventoryEight.x509ChoiceCount == 1 && capturedCerts == [fakeCert])
let notMatched = try ExecutableInspector.inspect(cmsExecutable, developerCertificateFingerprints: ["not-a-real-fingerprint"])
precondition(notMatched.matchedDeveloperCertificateChecks?.isEmpty == true)
precondition(cmsSignature.matchedDeveloperCertificateChecks == nil)
#if canImport(CryptoKit)
let fakeFingerprint = CertificateInspector.inventoryMember(fakeCert).sha256!
let matched = try ExecutableInspector.inspect(cmsExecutable, developerCertificateFingerprints: [fakeFingerprint])
precondition(matched.matchedDeveloperCertificateChecks?.count == 1)
precondition(matched.matchedDeveloperCertificateChecks?.first?.sha256 == fakeFingerprint)
// A synthetic certificate must never become trusted merely by being supplied in CMS.
precondition(matched.matchedDeveloperCertificateChecks?.first?.offlineChain?.trusted != true)
#endif
let diagnosticEight = DiagnosticReport(schemaVersion: 8, capturedAt: experiment.capturedAt, osVersion: experiment.osVersion, model: experiment.model, bundleIdentifier: experiment.bundleIdentifier, version: "0.0.8", profile: p, profileStatus: "test", device: nil, signature: notMatched, signatureStatus: "test")
let decodedEight = try ResearchStore.importReport(ResearchStore.encoder().encode(diagnosticEight))
precondition(decodedEight.signature?.matchedDeveloperCertificateChecks?.isEmpty == true)
print("In-memory CMS candidate extraction, fingerprint selection and schema 8 compatibility tests passed.")


let comparisonNine = EntitlementValueInspector.compare(profile: ["same": ["PRIVATE"], "different": true, "profileOnly": "PRIVATE", "nested": ["x": [1, 2]]], executable: ["same": ["PRIVATE"], "different": 1, "executableOnly": "PRIVATE", "nested": ["x": [1, 2]]])
let statusesNine = Dictionary(uniqueKeysWithValues: comparisonNine.map { ($0.key, $0.status) })
precondition(statusesNine["same"] == "Exact match")
precondition(statusesNine["different"] == "Different")
precondition(statusesNine["profileOnly"] == "Profile only")
precondition(statusesNine["executableOnly"] == "Executable only")
precondition(statusesNine["nested"] == "Exact match")
var capturedEntitlementsNine: [String: Any]? = nil
_ = try ProfileInspector.inspect(cms, source: "test") { capturedEntitlementsNine = $0 }
let comparedNine = try ExecutableInspector.inspect(executable, profileEntitlements: capturedEntitlementsNine)
precondition(comparedNine.entitlementValueComparison?.first { $0.key == "get-task-allow" }?.status == "Exact match")
let diagnosticNine = DiagnosticReport(schemaVersion: 9, capturedAt: experiment.capturedAt, osVersion: experiment.osVersion, model: experiment.model, bundleIdentifier: experiment.bundleIdentifier, version: "0.0.9", profile: p, profileStatus: "test", device: nil, signature: comparedNine, signatureStatus: "test")
let bytesNine = try ResearchStore.encoder().encode(diagnosticNine)
let decodedNine = try ResearchStore.importReport(bytesNine)
precondition(decodedNine.signature?.entitlementValueComparison?.count == 2)
precondition(!String(decoding: try! JSONEncoder().encode(comparisonNine), as: UTF8.self).contains("PRIVATE"))
print("Static entitlement comparison, privacy and schema 9 compatibility tests passed.")


// Separately hash the bytes before and within the signature region.
// Synthetic CMS bytes are unverified metadata, not an authentic signature.
#if canImport(CryptoKit)
let regionTen = try ExecutableInspector.inspect(cmsExecutable)
precondition(regionTen.preSignatureByteCount == 48)
precondition(regionTen.trailingByteCount == 0)
precondition(regionTen.preSignatureSHA256 == SHA256.hash(data: cmsExecutable.prefix(48)).map { String(format: "%02x", $0) }.joined())
precondition(regionTen.signatureRegionSHA256 == SHA256.hash(data: cmsExecutable.dropFirst(48)).map { String(format: "%02x", $0) }.joined())
let diagnosticTen = DiagnosticReport(schemaVersion: 10, capturedAt: experiment.capturedAt, osVersion: experiment.osVersion, model: experiment.model, bundleIdentifier: experiment.bundleIdentifier, version: "0.0.10", profile: p, profileStatus: "test", device: nil, signature: regionTen, signatureStatus: "test")
let decodedTen = try ResearchStore.importReport(ResearchStore.encoder().encode(diagnosticTen))
precondition(decodedTen.signature?.preSignatureSHA256 == regionTen.preSignatureSHA256)
precondition(ResearchComparison.compare(decodedTen, decodedTen).first { $0.field == "Pre-signature bytes SHA-256" }?.changed == false)
print("Renewal region fingerprints and schema 10 compatibility tests passed.")
#endif


// Lifecycle scenarios are independent date arithmetic; no system clock or trust changes.
let lifecycleEleven = LifecycleInspector.inspect(p, at: expiry.addingTimeInterval(-3600))!
precondition(lifecycleEleven.actual.state == "Expires within 2 hours")
precondition(lifecycleEleven.simulated.count == 7)
precondition(lifecycleEleven.simulated.first { $0.label == "One second before" }?.secondsRemaining == 1)
precondition(lifecycleEleven.simulated.first { $0.label == "At expiration" }?.state == "Expired by profile date")
precondition(lifecycleEleven.simulated.first { $0.label == "One second after" }?.secondsRemaining == -1)
precondition(LifecycleInspector.inspect(nil, at: expiry) == nil)
precondition(LifecycleInspector.sample("Before issuance", at: expiry.addingTimeInterval(-2), issued: expiry.addingTimeInterval(-1), expiry: expiry).state == "Before issuance")

func fixtureProfileEleven(issued: Date, end: Date, uuid: String) throws -> ProfileSummary {
    let data = try PropertyListSerialization.data(fromPropertyList: [
        "Name": "Lifecycle fixture", "CreationDate": issued, "ExpirationDate": end, "UUID": uuid,
        "Entitlements": ["application-identifier": "TEAM.example.signlab", "get-task-allow": true],
        "DeveloperCertificates": [fakeCert]
    ], format: .xml, options: 0)
    let enc = tlv(0x30, tlv(0x06, oid + [1]) + tlv(0xa0, tlv(0x04, Array(data))))
    let body = tlv(0x02, [1]) + tlv(0x31, []) + enc + tlv(0x31, [])
    return try ProfileInspector.inspect(Data(tlv(0x30, tlv(0x06, oid + [2]) + tlv(0xa0, tlv(0x30, body)))), source: "SignLab embedded profile")
}
let issueEleven = expiry.addingTimeInterval(-604800)
let profileBeforeEleven = try fixtureProfileEleven(issued: issueEleven, end: expiry, uuid: "synthetic-A")
let profileAfterEleven = try fixtureProfileEleven(issued: issueEleven.addingTimeInterval(120), end: expiry.addingTimeInterval(120), uuid: "synthetic-B")
var beforeEleven = DiagnosticReport(schemaVersion: 11, capturedAt: issueEleven.addingTimeInterval(10), osVersion: "test", model: "iPhone", bundleIdentifier: "example.signlab", version: "0.0.11", profile: profileBeforeEleven, profileStatus: "test", device: nil, signature: signature, signatureStatus: "test")
beforeEleven.persistenceMarker = "fixture-marker"
var afterEleven = DiagnosticReport(schemaVersion: 11, capturedAt: issueEleven.addingTimeInterval(130), osVersion: "test", model: "iPhone", bundleIdentifier: "example.signlab", version: "0.0.11", profile: profileAfterEleven, profileStatus: "test", device: nil, signature: signature, signatureStatus: "test")
afterEleven.persistenceMarker = beforeEleven.persistenceMarker
afterEleven.lifecycle = LifecycleInspector.inspect(profileAfterEleven, at: afterEleven.capturedAt)
precondition(afterEleven.lifecycle?.validitySeconds == 604800)
#if canImport(CryptoKit)
afterEleven.renewalComparison = RenewalInspector.compare(current: afterEleven, history: [afterEleven, beforeEleven])
precondition(afterEleven.renewalComparison?.sameVersion == true)
precondition(afterEleven.renewalComparison?.profileFingerprintChanged == true)
precondition(afterEleven.renewalComparison?.profileUUIDChanged == true)
precondition(afterEleven.renewalComparison?.expirationExtensionSeconds == 120)
precondition(afterEleven.renewalComparison?.certificateFingerprintsUnchanged == true)
precondition(afterEleven.renewalComparison?.persistenceMarkerUnchanged == true)
precondition(RenewalInspector.compare(current: afterEleven, history: [afterEleven]) == nil)
#endif
let decodedEleven = try ResearchStore.importReport(ResearchStore.encoder().encode(afterEleven))
precondition(decodedEleven.lifecycle?.simulated.count == 7)
precondition(decodedEleven.renewalComparison?.expirationExtensionSeconds == afterEleven.renewalComparison?.expirationExtensionSeconds)
precondition(old.lifecycle == nil && old.renewalComparison == nil)
print("Lifecycle boundaries, renewal evidence and schema 11 compatibility tests passed.")


let reminderPointsTwelve = ReminderPlanner.plan(profileBeforeEleven, at: issueEleven)
precondition(reminderPointsTwelve.map(\.hoursBefore) == [48, 24, 2])
precondition(reminderPointsTwelve.first?.scheduledAt == expiry.addingTimeInterval(-172800))
precondition(ReminderPlanner.plan(profileBeforeEleven, at: expiry.addingTimeInterval(-86400)).map(\.hoursBefore) == [2])
precondition(ReminderPlanner.plan(profileBeforeEleven, at: expiry).isEmpty)
precondition(ReminderPlanner.plan(p, at: issueEleven).isEmpty)
var reportTwelve = DiagnosticReport(schemaVersion: 12, capturedAt: issueEleven, osVersion: "test", model: "iPhone", bundleIdentifier: "example.signlab", version: "0.0.12", profile: profileBeforeEleven, profileStatus: "test", device: nil, signature: signature, signatureStatus: "test")
reportTwelve.persistenceMarker = "fixture-marker"
reportTwelve.signingHealth = SigningHealthInspector.inspect(reportTwelve)
precondition(reportTwelve.signingHealth?.profileDateStatus == "Within profile dates")
precondition(reportTwelve.signingHealth?.persistenceMarkerPresent == true)
precondition(reportTwelve.signingHealth?.codePageConsistency == "Unavailable")
reportTwelve.reminderStatus = ReminderStatus(enabled: true, status: "Synthetic schedule", scheduled: reminderPointsTwelve)
let decodedTwelve = try ResearchStore.importReport(ResearchStore.encoder().encode(reportTwelve))
precondition(decodedTwelve.reminderStatus?.scheduled.count == 3)
precondition(decodedTwelve.signingHealth?.persistenceMarkerPresent == true)
precondition(old.signingHealth == nil && old.reminderStatus == nil)
print("Reminder scheduling thresholds, signing health and schema 12 compatibility tests passed.")


// Synthetic DER property-list fixture: comparison, malformed input and privacy.
func derPairThirteen(_ key: String, _ value: [UInt8]) -> [UInt8] {
    tlv(0x30, tlv(0x0c, Array(key.utf8)) + value)
}
let derPairsThirteen = derPairThirteen("get-task-allow", tlv(0x01, [255])) + derPairThirteen("application-identifier", tlv(0x0c, Array("PRIVATE.VALUE".utf8)))
let derPayloadThirteen = Data(tlv(0x70, tlv(0x02, [1]) + tlv(0xb0, derPairsThirteen)))
let derResultThirteen = DEREntitlementInspector.inspect(derPayloadThirteen, xml: ["get-task-allow": true, "application-identifier": "PRIVATE.VALUE"])
precondition(derResultThirteen.keys?.count == 2)
precondition(derResultThirteen.xmlComparison?.allSatisfy { $0.status == "Exact match" } == true)
precondition(!String(decoding: try! JSONEncoder().encode(derResultThirteen), as: UTF8.self).contains("PRIVATE.VALUE"))
let duplicateThirteen = Data(tlv(0xb0, derPairThirteen("x", tlv(0x01, [0])) + derPairThirteen("x", tlv(0x01, [255]))))
for malformed in [duplicateThirteen, Data(derPayloadThirteen.dropLast()), derPayloadThirteen + Data([0]), Data(tlv(0xb0, derPairThirteen("x", tlv(0x01, [1]))))] {
    precondition(DEREntitlementInspector.inspect(malformed, xml: nil).keys == nil)
}
let derBlobThirteen = words([0xfade7172, UInt32(8 + derPayloadThirteen.count)], big: true) + Array(derPayloadThirteen)
let combinedThirteen = words([0xfade0cc0, UInt32(28 + blob.count + derBlobThirteen.count), 2, 5, 28, 7, UInt32(28 + blob.count)], big: true) + blob + derBlobThirteen
let executableThirteen = Data(header + words([0x1d, 16, 48, UInt32(combinedThirteen.count)]) + combinedThirteen)
let signatureThirteen = try ExecutableInspector.inspect(executableThirteen)
precondition(signatureThirteen.derEntitlementsPresent == true)
precondition(signatureThirteen.derEntitlementInspection?.xmlComparison?.allSatisfy { $0.status == "Exact match" } == true)
let reportThirteen = DiagnosticReport(schemaVersion: 13, capturedAt: issueEleven, osVersion: "test", model: "iPhone", bundleIdentifier: "example.signlab", version: "0.0.13", profile: p, profileStatus: "test", device: nil, signature: signatureThirteen, signatureStatus: "test")
let decodedThirteen = try ResearchStore.importReport(ResearchStore.encoder().encode(reportThirteen))
precondition(decodedThirteen.signature?.derEntitlementInspection?.keys?.count == 2)
precondition(p.derProfilePresent == false)
print("DER read-only decoding, XML comparison, malformed input, privacy and schema 13 tests passed.")


// CMS checks must never report success for a certificate inventory without a signer.
let incompleteFourteen = CMSInspector.inspect(cms)
precondition(incompleteFourteen.signatureMatches == nil)
precondition(incompleteFourteen.contentDigestMatches == nil)
precondition(CMSInspector.inspect(Data([0x30, 0x80])).signatureMatches == nil)
#if canImport(Security) && canImport(CryptoKit)
if let fixture = ProcessInfo.processInfo.environment["SIGNLAB_CMS_FIXTURE"] {
    let attached = try Data(contentsOf: URL(fileURLWithPath: fixture + "/attached.der"))
    let detached = try Data(contentsOf: URL(fileURLWithPath: fixture + "/detached.der"))
    let payload = try Data(contentsOf: URL(fileURLWithPath: fixture + "/payload"))
    let a = CMSInspector.inspect(attached)
    precondition(a.contentDigestMatches == true && a.signatureMatches == true)
    precondition(a.basicCertificateTrust != true) // self-signed throwaway fixture is not trusted
    let b = CMSInspector.inspect(detached, detached: payload)
    precondition(b.contentDigestMatches == true && b.signatureMatches == true)
    let wrong = CMSInspector.inspect(detached, detached: payload + Data([0]))
    precondition(wrong.contentDigestMatches == false && wrong.signatureMatches == true)
    var corrupted = detached
    corrupted[corrupted.count - 1] ^= 1
    let c = CMSInspector.inspect(corrupted, detached: payload)
    precondition(c.signatureMatches != true)
}
#endif
let reportFourteen = DiagnosticReport(schemaVersion: 14, capturedAt: issueEleven, osVersion: "test", model: "iPhone", bundleIdentifier: "example.signlab", version: "0.0.14", profile: p, profileStatus: "test", device: nil, signature: signatureThirteen, signatureStatus: "test")
let decodedFourteen = try ResearchStore.importReport(ResearchStore.encoder().encode(reportFourteen))
precondition(decodedFourteen.profile?.cmsCheck?.signatureMatches == nil)
print("CMS subset, malformed-input handling and schema 14 compatibility tests passed.")

#if canImport(Security) && canImport(CryptoKit)
precondition(CMSInspector.inspect(Data([0x30, 0x80])).evaluationStage == "ContentInfo")
// The inventory-only fixture has an empty digest algorithm set, so evaluation stops before certificates.
precondition(incompleteFourteen.evaluationStage == "Digest algorithm set", "Unexpected CMS stage: \(incompleteFourteen.evaluationStage ?? "nil")")
#endif
let reportFifteen = DiagnosticReport(schemaVersion: 15, capturedAt: issueEleven, osVersion: "test", model: "iPhone", bundleIdentifier: "example.signlab", version: "0.0.15", profile: p, profileStatus: "test", device: nil, signature: signatureThirteen, signatureStatus: "test")
let decodedFifteen = try ResearchStore.importReport(ResearchStore.encoder().encode(reportFifteen))
precondition(decodedFifteen.schemaVersion == 15)
precondition(decodedFifteen.profile?.cmsCheck?.evaluationStage == p.cmsCheck?.evaluationStage)
print("CMS stage reporting and schema 15 compatibility tests passed.")


#if canImport(Security) && canImport(CryptoKit)
if let fixture = ProcessInfo.processInfo.environment["SIGNLAB_CMS_FIXTURE"] {
    let legacy = try Data(contentsOf: URL(fileURLWithPath: fixture + "/legacy.der"))
    let check = CMSInspector.inspect(legacy)
    precondition(check.digestAlgorithm == "SHA-1" && check.legacyDigest == true)
    precondition(check.digestOIDHex == "2b0e03021a")
    precondition(check.contentDigestMatches == true && check.signatureMatches == true)
    precondition(check.basicCertificateTrust != true)
    var corrupt = legacy
    corrupt[corrupt.count - 1] ^= 1
    precondition(CMSInspector.inspect(corrupt).signatureMatches != true)
}
#endif
let reportSixteen = DiagnosticReport(schemaVersion: 16, capturedAt: issueEleven, osVersion: "test", model: "iPhone", bundleIdentifier: "example.signlab", version: "0.0.16", profile: p, profileStatus: "test", device: nil, signature: signatureThirteen, signatureStatus: "test")
precondition(try! ResearchStore.importReport(ResearchStore.encoder().encode(reportSixteen)).schemaVersion == 16)
print("Legacy CMS verification and schema 16 compatibility tests passed.")
