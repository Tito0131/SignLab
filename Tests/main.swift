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
