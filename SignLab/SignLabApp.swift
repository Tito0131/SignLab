import SwiftUI
import UniformTypeIdentifiers
import UIKit

@main struct SignLabApp: App {
    var body: some Scene { WindowGroup { Dashboard() } }
}

struct DiagnosticReport: Codable {
    let schemaVersion: Int
    let capturedAt: Date
    let osVersion: String
    let model: String
    let bundleIdentifier: String
    let version: String
    let profile: ProfileSummary?
    let profileStatus: String
}

struct Dashboard: View {
    @State private var profile: ProfileSummary?
    @State private var status = "Not inspected"
    @State private var importing = false
    @State private var reportText = ""
    @State private var showingExport = false
    private var appVersion: String { Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "Unknown" }
    private var bundleID: String { Bundle.main.bundleIdentifier ?? "Unknown" }
    var body: some View {
        NavigationStack {
            List {
                Section("Device & application") {
                    LabeledContent("iOS", value: UIDevice.current.systemVersion)
                    LabeledContent("Device", value: UIDevice.current.model)
                    LabeledContent("SignLab", value: appVersion)
                    LabeledContent("Bundle ID", value: bundleID)
                }
                Section("Provisioning inspection") {
                    Button { inspectSelf() } label: { Label("Inspect SignLab", systemImage: "checkmark.shield") }
                    Button { importing = true } label: { Label("Import provisioning profile", systemImage: "doc.badge.plus") }
                    Text(status).font(.footnote).foregroundStyle(.secondary)
                    if let p = profile {
                        LabeledContent("Source", value: p.source)
                        LabeledContent("Profile", value: p.name ?? "Unknown")
                        LabeledContent("Application ID", value: p.appIdentifier ?? "Unknown")
                        if let creation = p.creation { LabeledContent("Issued", value: creation.formatted(date: .abbreviated, time: .shortened)) }
                        if let expiry = p.expiration {
                            LabeledContent("Expires", value: expiry.formatted(date: .abbreviated, time: .shortened))
                            TimelineView(.periodic(from: .now, by: 60)) { context in
                                let remaining = expiry.timeIntervalSince(context.date)
                                LabeledContent("Time remaining", value: remaining > 0 ? "\(Int(remaining / 86400))d \(Int(remaining.truncatingRemainder(dividingBy: 86400) / 3600))h \(Int(remaining.truncatingRemainder(dividingBy: 3600) / 60))m" : "Expired")
                                    .foregroundStyle(remaining > 0 ? Color.primary : Color.red)
                            }
                        }
                        LabeledContent("Authorized devices", value: String(p.deviceCount))
                        LabeledContent("Certificates", value: String(p.certificateCount))
                        LabeledContent("Debug entitlement", value: p.developmentDebugging.map { $0 ? "Yes" : "No" } ?? "Not specified")
                        LabeledContent("All devices", value: p.allDevices.map { $0 ? "Yes" : "No" } ?? "Not specified")
                        DisclosureGroup("Profile entitlement keys (\(p.entitlementKeys.count))") {
                            ForEach(p.entitlementKeys, id: \.self) { Text($0).font(.footnote.monospaced()).textSelection(.enabled) }
                        }
                        Text(p.verification).font(.footnote).foregroundStyle(.secondary)
                    }
                }
                Section("Research") {
                    Button { prepareReport() } label: { Label("Review diagnostic export", systemImage: "square.and.arrow.up") }
                    Text("Read-only, offline inspection. No signing credentials, device identifiers, network requests, or system modifications. Profile permissions are not necessarily the app's actual signed entitlements.").font(.footnote).foregroundStyle(.secondary)
                }
            }
            .navigationTitle("SignLab")
            .onAppear { if status == "Not inspected" { inspectSelf() } }
            .fileImporter(isPresented: $importing, allowedContentTypes: [.data], allowsMultipleSelection: false) { result in
                do {
                    let urls = try result.get()
                    guard let url = urls.first else { return }
                    let scoped = url.startAccessingSecurityScopedResource()
                    defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                    try readProfile(url, source: "Imported profile")
                } catch { profile = nil; status = error.localizedDescription }
            }
            .sheet(isPresented: $showingExport) {
                NavigationStack {
                    ScrollView { Text(reportText).font(.system(.footnote, design: .monospaced)).textSelection(.enabled).padding() }
                        .navigationTitle("Diagnostic report")
                        .navigationBarTitleDisplayMode(.inline)
                        .toolbar {
                            ToolbarItem(placement: .cancellationAction) { Button("Done") { showingExport = false } }
                            ToolbarItem(placement: .primaryAction) { ShareLink(item: reportText) }
                        }
                }
            }
        }
    }
    private func inspectSelf() {
        guard let url = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision") else {
            profile = nil; status = "No embedded provisioning profile found. This does not establish the app's trust status."; return
        }
        do { try readProfile(url, source: "SignLab embedded profile") }
        catch { profile = nil; status = error.localizedDescription }
    }
    private func readProfile(_ url: URL, source: String) throws {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let data = try handle.read(upToCount: 8 * 1024 * 1024 + 1) ?? Data()
        profile = try ProfileInspector.inspect(data, source: source)
        status = "Profile metadata extracted; authenticity not verified."
    }
    private func prepareReport() {
        let report = DiagnosticReport(schemaVersion: 1, capturedAt: .now, osVersion: UIDevice.current.systemVersion, model: UIDevice.current.model, bundleIdentifier: bundleID, version: appVersion, profile: profile, profileStatus: status)
        let encoder = JSONEncoder(); encoder.outputFormatting = [.prettyPrinted, .sortedKeys]; encoder.dateEncodingStrategy = .iso8601
        // Profile names can contain personal information; review before sharing.
        do { reportText = String(decoding: try encoder.encode(report), as: UTF8.self); showingExport = true }
        catch { status = "Report generation failed." }
    }
}
