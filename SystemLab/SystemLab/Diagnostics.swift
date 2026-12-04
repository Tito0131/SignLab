import Foundation

struct LabReport: Codable {
    let schemaVersion: Int
    let appVersion: String
    let capturedAt: Date
    let operatingSystem: String
    let architecture: String
    let pointerWidthBits: Int
    let byteOrder: String
    let pageSizeBytes: Int
    let processorCount: Int
    let activeProcessorCount: Int
    let physicalMemoryBytes: UInt64
    let uptimeSeconds: TimeInterval
    let ownProcessID: Int32
    let ownScratchFileRoundTrip: Bool
    let limitation: String
}

enum LabDiagnostics {
    static var architecture: String {
        #if arch(arm64)
        return "arm64"
        #elseif arch(x86_64)
        return "x86_64"
        #else
        return "other"
        #endif
    }

    static func scratchTest(directory: URL = FileManager.default.temporaryDirectory) -> Bool {
        let url = directory.appendingPathComponent("SystemLab-\(UUID().uuidString).tmp")
        defer { try? FileManager.default.removeItem(at: url) }
        let sample = Data("SystemLab local scratch test".utf8)
        do {
            try sample.write(to: url, options: .withoutOverwriting)
            return try Data(contentsOf: url) == sample
        } catch {
            return false
        }
    }

    static func capture() -> LabReport {
        let p = ProcessInfo.processInfo
        return LabReport(
            schemaVersion: 1,
            appVersion: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "test",
            capturedAt: Date(),
            operatingSystem: p.operatingSystemVersionString,
            architecture: architecture,
            pointerWidthBits: MemoryLayout<UnsafeRawPointer>.size * 8,
            byteOrder: UInt16(littleEndian: 1) == 1 ? "little-endian" : "big-endian",
            pageSizeBytes: getPageSize(),
            processorCount: p.processorCount,
            activeProcessorCount: p.activeProcessorCount,
            physicalMemoryBytes: p.physicalMemory,
            uptimeSeconds: p.systemUptime,
            ownProcessID: p.processIdentifier,
            ownScratchFileRoundTrip: scratchTest(),
            limitation: "Public process/device metadata and own temporary-directory round trip only; not a kernel inspection, sandbox escape test or authorization verdict."
        )
    }

    private static func getPageSize() -> Int {
        systemPageSize()
    }

    static func json(_ report: LabReport) throws -> Data {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try encoder.encode(report)
    }
}

#if canImport(Darwin)
import Darwin
private func systemPageSize() -> Int { Int(getpagesize()) }
#elseif canImport(Glibc)
import Glibc
private func systemPageSize() -> Int { Int(getpagesize()) }
#else
private func systemPageSize() -> Int { 0 }
#endif
