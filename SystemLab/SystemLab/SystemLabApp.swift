import SwiftUI
import Foundation

@main
struct SystemLabApp: App {
    var body: some Scene {
        WindowGroup { Dashboard() }
    }
}

private struct ExportFile: Identifiable {
    let id = UUID()
    let url: URL
}

private struct Dashboard: View {
    @State private var report: LabReport?
    @State private var export: ExportFile?
    @State private var error: String?
    @State private var busy = false
    @AppStorage("SystemLab.persistence") private var marker = ""

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Label("Read-only system research", systemImage: "shield.checkered")
                        .font(.headline)
                    Text("Public APIs only. No privileged operations, network requests or security modifications.")
                        .font(.footnote).foregroundStyle(.secondary)
                    Button {
                        inspect()
                    } label: {
                        Label(busy ? "Inspecting…" : "Inspect", systemImage: "magnifyingglass")
                    }.disabled(busy)
                }
                if let r = report {
                    Section("Architecture") {
                        LabeledContent("CPU", value: r.architecture)
                        LabeledContent("Pointer width", value: "\(r.pointerWidthBits) bits")
                        LabeledContent("Byte order", value: r.byteOrder)
                        LabeledContent("VM page size", value: "\(r.pageSizeBytes) bytes")
                    }
                    Section("Device and process") {
                        LabeledContent("OS", value: r.operatingSystem)
                        LabeledContent("Processor count", value: "\(r.processorCount)")
                        LabeledContent("Active processors", value: "\(r.activeProcessorCount)")
                        LabeledContent("Physical RAM", value: ByteCountFormatter.string(fromByteCount: Int64(r.physicalMemoryBytes), countStyle: .memory))
                        LabeledContent("System uptime", value: "\(Int(r.uptimeSeconds)) s")
                        LabeledContent("Own process ID", value: "\(r.ownProcessID)")
                    }
                    Section("Local storage") {
                        LabeledContent("Scratch file round trip", value: r.ownScratchFileRoundTrip ? "Passed" : "Failed")
                        LabeledContent("Local marker", value: marker.isEmpty ? "Absent" : "Present")
                        Text(r.limitation).font(.footnote).foregroundStyle(.secondary)
                    }
                    Section("Diagnostics") {
                        LabeledContent("Captured", value: r.capturedAt.formatted())
                        Button { save(r) } label: { Label("Export JSON", systemImage: "square.and.arrow.up") }
                    }
                }
                Section("About") {
                    LabeledContent("Version", value: "0.0.1")
                    Text("SystemLab is independent of SignLab. This app observes its own process and ordinary public device information only.")
                        .font(.footnote)
                }
            }
            .navigationTitle("SystemLab")
            .onAppear { if marker.isEmpty { marker = UUID().uuidString } }
            .sheet(item: $export) { item in
                NavigationStack {
                    VStack(spacing: 20) {
                        Text(item.url.lastPathComponent).font(.footnote)
                        ShareLink(item: item.url) {
                            Label("Share diagnostic JSON", systemImage: "square.and.arrow.up")
                        }.buttonStyle(.borderedProminent)
                    }.padding()
                    .navigationTitle("Export")
                    .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Done") { export = nil } } }
                }
            }
            .alert("Export failed", isPresented: Binding(get: { error != nil }, set: { if !$0 { error = nil } })) {
                Button("OK") { error = nil }
            } message: { Text(error ?? "") }
        }
    }

    private func inspect() {
        busy = true
        report = LabDiagnostics.capture()
        busy = false
    }

    private func save(_ report: LabReport) {
        do {
            let data = try LabDiagnostics.json(report)
            let url = FileManager.default.temporaryDirectory.appendingPathComponent("SystemLab-Diagnostic-\(UUID().uuidString).json")
            try data.write(to: url, options: .withoutOverwriting)
            export = ExportFile(url: url)
        } catch {
            self.error = error.localizedDescription
        }
    }
}
