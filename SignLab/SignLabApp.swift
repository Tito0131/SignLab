import SwiftUI
import UniformTypeIdentifiers
import UIKit
import Darwin
import UserNotifications

@main struct SignLabApp: App {
    var body: some Scene { WindowGroup { Dashboard() } }
}

struct Dashboard: View {
    enum ImportKind { case profile, report }
    @State private var profile: ProfileSummary?
    @State private var signature: SignatureSummary?
    @State private var status = "Not inspected"
    @State private var signatureStatus = "Not inspected"
    @State private var importing = false
    @State private var importKind: ImportKind = .profile
    private struct PreparedExport: Identifiable {
        let id: UUID
        let text: String
        let fileURL: URL
        let byteCount: Int
    }
    @State private var preparedExport: PreparedExport?
    @State private var reports: [DiagnosticReport] = []
    @State private var historyStatus = ""
    @State private var historyAvailable = true
    @State private var selectedBaseline: String?
    @State private var busy = false
    @State private var initialized = false
    @State private var confirmClear = false
    @State private var reminderBusy = false
    @State private var reminderStatus: ReminderStatus?
    @AppStorage("SignLab.expiryReminders.enabled") private var remindersEnabled = false
    @AppStorage("SignLab.persistenceMarker.v1") private var persistenceMarker = ""
    @AppStorage("SignLab.persistenceMarkerDate.v1") private var persistenceMarkerTime = 0.0
    private var appVersion: String { Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "Unknown" }
    private var bundleID: String { Bundle.main.bundleIdentifier ?? "Unknown" }
    private var device: DeviceSummary {
        var info = utsname(); uname(&info)
        let hardware = withUnsafeBytes(of: &info.machine) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
        #if arch(arm64)
        let arch = "arm64"
        #elseif arch(x86_64)
        let arch = "x86_64"
        #else
        let arch = "Unknown"
        #endif
        return DeviceSummary(hardwareModel: hardware, osBuildDescription: ProcessInfo.processInfo.operatingSystemVersionString, architecture: arch, physicalMemoryBytes: ProcessInfo.processInfo.physicalMemory)
    }
    var body: some View {
        NavigationStack {
            List {
                healthSection
                deviceSection
                provisioningSection
                certificateSection
                signatureSection
                renewalSection
                lifecycleSection
                reminderSection
                researchSection
                Section("Research limitations") {
                    Text("Read-only, offline diagnostics. No signing, renewal, device pairing or system modifications. CMS checks are limited; Apple-specific authorization and effective runtime entitlements are not verified. Exports include bundle IDs, profile UUIDs and fingerprints; review before sharing.").font(.footnote).foregroundStyle(.secondary)
                }
            }
            .navigationTitle("SignLab")
            .onAppear {
                guard !initialized else { return }; initialized = true
                do { reports = try ResearchStore.load() } catch { historyAvailable = false; historyStatus = "History could not be loaded. Original file preserved; clear history to reset." }
                inspectSelf()
            }
            .fileImporter(isPresented: $importing, allowedContentTypes: [.data], allowsMultipleSelection: false) { result in
                do {
                    guard let url = try result.get().first else { return }
                    if importKind == .profile { inspectImported(url) }
                    else {
                        let scoped = url.startAccessingSecurityScopedResource(); defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                        let report = try ResearchStore.importReport(ResearchStore.boundedRead(url, limit: ResearchStore.maxReportBytes))
                        store(report); selectedBaseline = report.id
                    }
                } catch { historyStatus = error.localizedDescription }
            }
            .sheet(item: $preparedExport) { export in
                NavigationStack {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 12) {
                            Text("JSON report · \(export.byteCount) bytes")
                                .font(.caption).foregroundStyle(.secondary)
                            Text(export.text)
                                .font(.system(.footnote, design: .monospaced))
                                .foregroundStyle(Color.primary)
                                .textSelection(.enabled)
                                .fixedSize(horizontal: false, vertical: true)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .padding()
                    }
                    .navigationTitle("Diagnostic report")
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) { Button("Done") { preparedExport = nil } }
                        ToolbarItemGroup(placement: .primaryAction) {
                            Button {
                                UIPasteboard.general.string = export.text
                            } label: { Image(systemName: "doc.on.doc") }
                            .accessibilityLabel("Copy diagnostic JSON")
                            ShareLink(item: export.fileURL)
                        }
                    }
                }
            }
            .confirmationDialog("Delete all local research snapshots?", isPresented: $confirmClear, titleVisibility: .visible) {
                Button("Delete history", role: .destructive) {
                    do { try ResearchStore.save([]); reports = []; selectedBaseline = nil; historyAvailable = true; historyStatus = "History cleared." }
                    catch { historyStatus = error.localizedDescription }
                }
            }
        }
    }
    private var deviceSection: some View {
        Section("Device information") {
            LabeledContent("iOS", value: UIDevice.current.systemVersion)
            LabeledContent("OS build description", value: device.osBuildDescription)
            LabeledContent("Hardware", value: device.hardwareModel)
            LabeledContent("Architecture", value: device.architecture)
            LabeledContent("Physical memory", value: ByteCountFormatter.string(fromByteCount: Int64(clamping: device.physicalMemoryBytes), countStyle: .memory))
            LabeledContent("SignLab", value: appVersion)
            LabeledContent("Bundle ID", value: bundleID)
        }
    }
    private var provisioningSection: some View {
        Section("Provisioning information") {
            Button { inspectSelf() } label: { Label("Inspect SignLab", systemImage: "checkmark.shield") }.disabled(busy)
            Button { importKind = .profile; importing = true } label: { Label("Import provisioning profile", systemImage: "doc.badge.plus") }.disabled(busy)
            if busy { ProgressView("Inspecting…") }
            Text(status).font(.footnote).foregroundStyle(.secondary)
            if let p = profile {
                LabeledContent("Source", value: p.source)
                LabeledContent("Profile", value: p.name ?? "Unknown")
                LabeledContent("Application ID", value: p.appIdentifier ?? "Unknown")
                LabeledContent("Classification", value: p.classification ?? "Unknown")
                LabeledContent("Profile UUID", value: p.profileUUID ?? "Unavailable")
                if let c = p.creation { LabeledContent("Issued", value: displayDate(c)) }
                if let e = p.expiration {
                    LabeledContent("Expires", value: displayDate(e))
                    if let c = p.creation { LabeledContent("Profile duration", value: String(format: "%.2f days", e.timeIntervalSince(c)/86400)) }
                    TimelineView(.periodic(from: .now, by: 60)) { context in
                        let s = e.timeIntervalSince(context.date)
                        LabeledContent("Time remaining", value: s > 0 ? "\(Int(s/86400))d \(Int(s.truncatingRemainder(dividingBy: 86400)/3600))h \(Int(s.truncatingRemainder(dividingBy: 3600)/60))m" : "Expired").foregroundStyle(s > 0 ? Color.primary : .red)
                    }
                }
                LabeledContent("Authorized devices", value: String(p.deviceCount))
                LabeledContent("Certificates", value: String(p.certificateCount))
                LabeledContent("Debug entitlement", value: p.developmentDebugging.map { $0 ? "Yes" : "No" } ?? "Not specified")
                LabeledContent("All devices", value: p.allDevices.map { $0 ? "Yes" : "No" } ?? "Not specified")
                DisclosureGroup("Profile entitlement keys (\(p.entitlementKeys.count))") { keysView(p.entitlementKeys) }
                if let hash = p.profileSHA256 {
                    DisclosureGroup("Profile file SHA-256") { Text(hash).font(.caption.monospaced()).textSelection(.enabled) }
                }
                if let present = p.derProfilePresent {
                    LabeledContent("Nested DER profile", value: present ? "Present; not authenticated" : "Not detected")
                    if let count = p.derProfileByteCount { LabeledContent("DER profile bytes", value: String(count)) }
                }
                if let check = p.cmsCheck { cmsView("Outer profile CMS", check) }
                if let check = p.nestedCMSCheck { cmsView("Nested profile CMS", check) }
                Text(p.verification).font(.footnote).foregroundStyle(.secondary)
            }
        }
    }
    private var certificateSection: some View {
        Section("Certificate information") {
            if let certs = profile?.certificates, !certs.isEmpty {
                ForEach(Array(certs.enumerated()), id: \.offset) { entry in
                    DisclosureGroup("Certificate \(entry.offset + 1)") {
                        let c = entry.element
                        LabeledContent("Issuer", value: c.issuer ?? "Unavailable")
                        LabeledContent("Valid from", value: displayDate(c.notBefore))
                        LabeledContent("Valid until", value: displayDate(c.notAfter))
                        if let end = c.notAfter, let expiry = profile?.expiration {
                            LabeledContent("Certificate end vs. profile end", value: String(format: "%.2f days", end.timeIntervalSince(expiry)/86400))
                        }
                        Text(c.sha256 ?? "Fingerprint unavailable").font(.caption.monospaced()).textSelection(.enabled)
                        Text(c.localTrust).font(.footnote)
                        if let chain = c.offlineChain {
                            DisclosureGroup("Offline X.509 chain") {
                                LabeledContent("Basic policy trusted", value: chain.trusted ? "Yes" : "No")
                                LabeledContent("Evaluated certificates", value: String(chain.evaluatedCertificateCount))
                                if let code = chain.errorCode {
                                    LabeledContent("Trust error code", value: String(code))
                                }
                                if let domain = chain.errorDomain { Text(domain).font(.caption) }
                                if let message = chain.errorMessage { Text(message).font(.footnote) }
                                ForEach(Array(chain.members.enumerated()), id: \.offset) { entry in
                                    VStack(alignment: .leading, spacing: 4) {
                                        Text("Chain certificate \(entry.offset + 1)").font(.subheadline.weight(.semibold))
                                        Text(entry.element.issuer ?? "Issuer unavailable").font(.caption)
                                        LabeledContent("Valid until", value: displayDate(entry.element.notAfter))
                                        Text(entry.element.sha256 ?? "Fingerprint unavailable").font(.caption.monospaced()).textSelection(.enabled)
                                    }
                                }
                                Text("System basic X.509 policy only; network fetching disabled. This is not iOS application authorization.").font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        Text(c.metadataStatus).font(.footnote).foregroundStyle(.secondary)
                    }
                }
                if let count = profile?.certificateCount, count > certs.count { Text("Only the first \(certs.count) certificates were inspected.").font(.footnote) }
            } else { Text("No certificate metadata available.").foregroundStyle(.secondary) }
            if let inventory = profile?.cmsCertificateInventory {
                DisclosureGroup("Provisioning CMS certificate inventory") {
                    LabeledContent("X.509 choices", value: String(inventory.x509ChoiceCount))
                    LabeledContent("Other choices", value: String(inventory.otherChoiceCount))
                    Text(inventory.status).font(.footnote)
                    if let members = inventory.members {
                        ForEach(Array(members.enumerated()), id: \.offset) { entry in
                            VStack(alignment: .leading, spacing: 4) {
                                Text("Container certificate \(entry.offset + 1)").font(.subheadline.weight(.semibold))
                                Text(entry.element.issuer ?? "Issuer unavailable").font(.caption)
                                LabeledContent("Valid until", value: displayDate(entry.element.notAfter))
                                Text(entry.element.sha256 ?? "Fingerprint unavailable").font(.caption.monospaced()).textSelection(.enabled)
                            }
                        }
                    }
                    Text("These are unverified container entries, not the developer certificate list or proof of CMS authenticity.").font(.caption).foregroundStyle(.secondary)
                }
            }
        }
    }
    private var signatureSection: some View {
        Section("Executable signature — SignLab only") {
            Text(signatureStatus).font(.footnote).foregroundStyle(.secondary)
            if let s = signature {
                LabeledContent("Format", value: s.format)
                LabeledContent("CPU", value: s.architecture)
                LabeledContent("Signature metadata", value: s.signaturePresent ? "Present" : "Not present")
                if let n = s.signatureBytes { LabeledContent("Signature size", value: "\(n) bytes") }
                LabeledContent("DER entitlements", value: s.derEntitlementInspection?.status ?? (s.derEntitlementsPresent.map { $0 ? "Present; not decoded" : "Not present" } ?? "Unavailable"))
                if let inspection = s.derEntitlementInspection {
                    DisclosureGroup("DER and XML entitlement comparison") {
                        if let keys = inspection.keys { keysView(keys) }
                        if let comparison = inspection.xmlComparison {
                            ForEach(comparison, id: \.key) { result in
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(result.key).font(.caption.monospaced())
                                    Text(result.status).font(.footnote)
                                }
                            }
                        }
                        Text("Read-only comparison of supported static encodings. No raw values are exported. Not a runtime entitlement or launch authorization verdict.").font(.caption).foregroundStyle(.secondary)
                    }
                }
                if let k = s.xmlEntitlementKeys {
                    DisclosureGroup("Signed XML entitlement keys (\(k.count))") { keysView(k) }
                    if let p = profile, p.source == "SignLab embedded profile" {
                        DisclosureGroup("Compare XML and profile keys") {
                            Text("Profile-only keys").font(.caption)
                            keysView(Array(Set(p.entitlementKeys).subtracting(k)).sorted())
                            Text("XML-only keys").font(.caption)
                            keysView(Array(Set(k).subtracting(p.entitlementKeys)).sorted())
                            Text("Differences are informational, not a signing verdict.").font(.caption)
                        }
                    }
                } else { Text("XML entitlement list unavailable; this does not establish that there are no entitlements.").font(.footnote) }
                if let hash = s.executableSHA256 { DisclosureGroup("Executable SHA-256") { Text(hash).font(.caption.monospaced()).textSelection(.enabled) } }
                if let prefixHash = s.preSignatureSHA256 {
                    DisclosureGroup("Renewal region fingerprints") {
                        if let count = s.preSignatureByteCount { LabeledContent("Pre-signature bytes", value: String(count)) }
                        Text("Pre-signature SHA-256").font(.caption)
                        Text(prefixHash).font(.caption.monospaced()).textSelection(.enabled)
                        if let hash = s.signatureRegionSHA256 {
                            Text("Signature region SHA-256").font(.caption)
                            Text(hash).font(.caption.monospaced()).textSelection(.enabled)
                        }
                        if let count = s.trailingByteCount { LabeledContent("Bytes after signature region", value: String(count)) }
                        Text("Exact on-disk region fingerprints; signing may also change Mach-O headers. Matching regions do not establish CMS authenticity or authorization.").font(.caption).foregroundStyle(.secondary)
                    }
                }
                if let cd = s.codeDirectory {
                    DisclosureGroup("Primary CodeDirectory") {
                        LabeledContent("Format version", value: cd.formatVersion)
                        LabeledContent("Hash algorithm", value: cd.hashAlgorithm)
                        LabeledContent("Code slots", value: String(cd.codeSlotCount))
                        LabeledContent("Declared signed bytes", value: String(cd.signedByteCount))
                        if let size = cd.pageSizeBytes { LabeledContent("Page size", value: "\(size) bytes") }
                        if let matching = cd.matchingCodeSlots {
                            LabeledContent("Matching code hashes", value: "\(matching) / \(cd.codeSlotCount)")
                        }
                        LabeledContent("CMS container", value: cd.cmsContainerPresent ? "Present; not verified" : "Not detected")
                        Text(cd.integrityStatus).font(.footnote)
                        if let checks = cd.entitlementSlotChecks {
                            ForEach(checks, id: \.slot) { check in
                                LabeledContent(check.slot == 5 ? "XML entitlement hash" : "DER entitlement hash", value: check.status)
                            }
                        }
                        Text("A match checks consistency only, not Apple's trust or launch authorization.").font(.caption).foregroundStyle(.secondary)
                    }
                } else { Text("Primary CodeDirectory analysis unavailable.").font(.footnote) }
                if let alternates = s.alternateCodeDirectories {
                    DisclosureGroup("Alternate CodeDirectories (\(alternates.count))") {
                        if alternates.isEmpty { Text("No supported alternate directory parsed.").font(.footnote) }
                        ForEach(Array(alternates.enumerated()), id: \.offset) { entry in
                            let cd = entry.element
                            VStack(alignment: .leading, spacing: 8) {
                                Text(cd.hashAlgorithm).font(.headline)
                                LabeledContent("Format", value: cd.formatVersion)
                                LabeledContent("Declared code slots", value: String(cd.codeSlotCount))
                                if let matching = cd.matchingCodeSlots { LabeledContent("Matching hashes", value: "\(matching) / \(cd.codeSlotCount)") }
                                Text(cd.integrityStatus).font(.footnote)
                                if let checks = cd.entitlementSlotChecks {
                                    ForEach(checks, id: \.slot) { check in
                                        LabeledContent(check.slot == 5 ? "XML entitlement hash" : "DER entitlement hash", value: check.status)
                                    }
                                }
                            }
                        }
                        if let failures = s.alternateDirectoryFailures, failures > 0 {
                            Text("\(failures) alternate directories could not be parsed.").font(.footnote)
                        }
                    }
                }
                if let inventory = s.executableCMSInventory {
                    DisclosureGroup("Executable CMS certificate inventory") {
                        LabeledContent("X.509 choices", value: String(inventory.x509ChoiceCount))
                        Text(inventory.status).font(.footnote)
                        if let members = inventory.members {
                            ForEach(Array(members.enumerated()), id: \.offset) { entry in
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("Container certificate \(entry.offset + 1)").font(.subheadline.weight(.semibold))
                                    Text(entry.element.issuer ?? "Issuer unavailable").font(.caption)
                                    LabeledContent("Valid until", value: displayDate(entry.element.notAfter))
                                    Text(entry.element.sha256 ?? "Fingerprint unavailable").font(.caption.monospaced()).textSelection(.enabled)
                                }
                            }
                            if let p = profile, p.source == "SignLab embedded profile",
                               let certs = p.certificates {
                                let profileHashes = Set(certs.compactMap(\.sha256))
                                let matches = Set(members.compactMap(\.sha256)).intersection(profileHashes)
                                LabeledContent("Shared certificate fingerprints", value: String(matches.count))
                            }
                        }
                        Text("Inventory and fingerprint matches do not identify the signer or verify CMS authenticity.").font(.caption).foregroundStyle(.secondary)
                    }
                } else if let message = s.executableCMSInventoryStatus {
                    Text(message).font(.footnote)
                }
                if let checks = s.matchedDeveloperCertificateChecks {
                    DisclosureGroup("Offline certificate chain comparison") {
                        if checks.isEmpty { Text("No matching developer certificate found in executable CMS.").font(.footnote) }
                        ForEach(Array(checks.enumerated()), id: \.offset) { entry in
                            VStack(alignment: .leading, spacing: 5) {
                                Text(entry.element.localTrust).font(.subheadline)
                                if let chain = entry.element.offlineChain {
                                    LabeledContent("Evaluated chain certificates", value: String(chain.evaluatedCertificateCount))
                                    if let error = chain.errorMessage { Text(error).font(.footnote) }
                                    if let code = chain.errorCode { LabeledContent("Trust error", value: String(code)) }
                                }
                                Text(entry.element.sha256 ?? "Fingerprint unavailable").font(.caption.monospaced()).textSelection(.enabled)
                            }
                        }
                        Text("Matches the installed app's embedded profile certificate by fingerprint. CMS entries are supplied as untrusted candidates only; default system anchors remain unchanged. This is basic X.509 validation, not CMS authentication or iOS launch authorization.").font(.caption).foregroundStyle(.secondary)
                    }
                }
                if let comparison = s.entitlementValueComparison {
                    DisclosureGroup("Embedded entitlement value comparison") {
                        ForEach(comparison, id: \.key) { result in
                            VStack(alignment: .leading, spacing: 3) {
                                Text(result.key).font(.caption.monospaced())
                                Text(result.status).font(.footnote)
                            }
                        }
                        Text("Exact property-list equality only; differences can be legitimate. Raw values are not exported. This compares the installed app's embedded profile with its XML signature, not effective runtime permissions.").font(.caption).foregroundStyle(.secondary)
                    }
                }
                if let check = s.cmsCheck { cmsView("Primary CodeDirectory CMS", check) }
                Text(s.verification).font(.footnote).foregroundStyle(.secondary)
            }
        }
    }
    private var renewalSection: some View {
        Section("Controlled renewal experiment") {
            Text("Create a local test marker, export a baseline, then renew the exact same IPA using your normal signing app. Reopen SignLab and inspect again. Do not delete the application.").font(.footnote)
            if persistenceMarker.isEmpty {
                LabeledContent("Local test marker", value: "Not created")
                Button("Create persistence test marker") {
                    persistenceMarkerTime = Date().timeIntervalSince1970
                    persistenceMarker = UUID().uuidString
                }
            } else {
                LabeledContent("Local test marker", value: "Present")
                Text(persistenceMarker).font(.caption.monospaced()).textSelection(.enabled)
                if persistenceMarkerTime > 0 {
                    LabeledContent("Created", value: displayDate(Date(timeIntervalSince1970: persistenceMarkerTime)))
                }
                Text("This random app-local marker is included in diagnostic exports. It is not a hardware or account identifier.").font(.caption).foregroundStyle(.secondary)
            }
        }
    }
    private var healthSection: some View {
        Section("Signing health — read-only") {
            if let health = makeReport().signingHealth {
                LabeledContent("Profile dates", value: health.profileDateStatus)
                LabeledContent("Certificate chain", value: health.matchedCertificateTrust)
                LabeledContent("Code-page consistency", value: health.codePageConsistency)
                LabeledContent("XML entitlement values", value: health.entitlementValueConsistency)
                LabeledContent("Local data marker", value: health.persistenceMarkerPresent ? "Present" : "Not created")
                Text(health.note).font(.caption).foregroundStyle(.secondary)
            } else { Text("Inspect SignLab to see its signing health.").font(.footnote) }
        }
    }
    private var reminderSection: some View {
        Section("Optional renewal reminders") {
            Text("Local alerts 48, 24 and 2 hours before the installed SignLab profile expires. They do not renew or sign apps.").font(.footnote)
            if remindersEnabled {
                Button("Disable reminders", role: .destructive) { disableReminders() }.disabled(reminderBusy)
                Button("Refresh scheduled reminders") { refreshReminders(requestPermission: true) }
                    .disabled(reminderBusy || busy || profile?.source != "SignLab embedded profile")
            } else {
                Button("Enable renewal reminders") {
                    remindersEnabled = true
                    refreshReminders(requestPermission: true)
                }.disabled(reminderBusy || busy || profile?.source != "SignLab embedded profile")
            }
            if reminderBusy { ProgressView() }
            if let status = reminderStatus {
                Text(status.status).font(.caption).foregroundStyle(.secondary)
                ForEach(status.scheduled) { point in
                    LabeledContent("\(point.hoursBefore) hours before", value: displayDate(point.scheduledAt))
                }
            }
            Text("Notifications require permission and may be suppressed or delayed by iOS. Scheduling is based on actual profile dates, never simulated dates. Reinspect after renewal to update the schedule.").font(.caption).foregroundStyle(.secondary)
        }
    }
    private func disableReminders() {
        remindersEnabled = false
        UNUserNotificationCenter.current().removePendingNotificationRequests(withIdentifiers: ReminderPlanner.identifiers)
        reminderStatus = ReminderStatus(enabled: false, status: "Disabled", scheduled: [])
    }
    private func refreshReminders(requestPermission: Bool) {
        guard remindersEnabled, !reminderBusy else { return }
        guard let p = profile, p.source == "SignLab embedded profile" else {
            reminderStatus = ReminderStatus(enabled: true, status: "Installed profile unavailable; no schedule refreshed.", scheduled: [])
            return
        }
        reminderBusy = true
        Task { @MainActor in
            defer { reminderBusy = false }
            let center = UNUserNotificationCenter.current()
            center.removePendingNotificationRequests(withIdentifiers: ReminderPlanner.identifiers)
            do {
                var settings = await center.notificationSettings()
                if requestPermission && settings.authorizationStatus == .notDetermined {
                    _ = try await center.requestAuthorization(options: [.alert, .sound])
                    settings = await center.notificationSettings()
                }
                guard settings.authorizationStatus == .authorized || settings.authorizationStatus == .provisional || settings.authorizationStatus == .ephemeral else {
                    reminderStatus = ReminderStatus(enabled: true, status: "Notification permission not granted. Enable notifications in iOS Settings.", scheduled: [])
                    return
                }
                var scheduled: [ReminderPoint] = []
                var failures = 0
                for point in ReminderPlanner.plan(p, at: Date()) {
                    let remaining = point.scheduledAt.timeIntervalSinceNow
                    guard remaining >= 1 else { continue }
                    let content = UNMutableNotificationContent()
                    content.title = "SignLab renewal reminder"
                    content.body = "Your SignLab provisioning profile expires in approximately \(point.hoursBefore) hours. Renew using your normal signing workflow."
                    content.sound = .default
                    let trigger = UNTimeIntervalNotificationTrigger(timeInterval: remaining, repeats: false)
                    do {
                        try await center.add(UNNotificationRequest(identifier: point.id, content: content, trigger: trigger))
                        scheduled.append(point)
                    } catch { failures += 1 }
                }
                let pending = Set(await center.pendingNotificationRequests().map(\.identifier))
                let verified = scheduled.filter { pending.contains($0.id) }
                failures += scheduled.count - verified.count
                let message = failures > 0 ? "Scheduled \(verified.count); \(failures) could not be confirmed." : verified.isEmpty ? "No future reminder thresholds remain." : "Confirmed \(verified.count) pending local reminders."
                reminderStatus = ReminderStatus(enabled: true, status: message, scheduled: verified)
            } catch {
                reminderStatus = ReminderStatus(enabled: true, status: "Notification setup failed.", scheduled: [])
            }
        }
    }
    private var lifecycleSection: some View {
        Section("Authorization lifecycle research") {
            if let lifecycle = LifecycleInspector.inspect(profile, at: Date()) {
                LabeledContent("Profile date status", value: lifecycle.actual.state)
                if let validity = lifecycle.validitySeconds {
                    LabeledContent("Declared lifespan", value: String(format: "%.2f days", validity / 86400))
                }
                DisclosureGroup("Simulated expiration timeline") {
                    ForEach(lifecycle.simulated) { sample in
                        VStack(alignment: .leading, spacing: 3) {
                            Text(sample.label).font(.subheadline.weight(.medium))
                            Text(sample.state).font(.footnote)
                            Text(displayDate(sample.evaluatedAt)).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
                Text(lifecycle.note).font(.caption).foregroundStyle(.secondary)
            } else { Text("Inspect a profile to evaluate its declared validity dates.").font(.footnote) }
            if let evidence = makeReport().renewalComparison {
                DisclosureGroup("Automatic renewal comparison") {
                    LabeledContent("Baseline", value: evidence.baselineVersion)
                    LabeledContent("Captured", value: displayDate(evidence.baselineCapturedAt))
                    LabeledContent("Same version", value: evidence.sameVersion ? "Yes" : "No")
                    if let delta = evidence.expirationExtensionSeconds {
                        LabeledContent("Expiration change", value: String(format: "%+.0f seconds", delta))
                    }
                    LabeledContent("New profile fingerprint", value: yesNo(evidence.profileFingerprintChanged))
                    LabeledContent("New profile UUID", value: yesNo(evidence.profileUUIDChanged))
                    LabeledContent("Same certificate fingerprints", value: yesNo(evidence.certificateFingerprintsUnchanged))
                    LabeledContent("Same pre-signature bytes", value: yesNo(evidence.preSignatureRegionUnchanged))
                    LabeledContent("Signature region changed", value: yesNo(evidence.signatureRegionChanged))
                    LabeledContent("Persistence marker preserved", value: yesNo(evidence.persistenceMarkerUnchanged))
                    Text(evidence.note).font(.caption).foregroundStyle(.secondary)
                }
            } else {
                Text("No eligible earlier profile snapshot. Save a baseline before your next ordinary renewal.").font(.footnote).foregroundStyle(.secondary)
            }
        }
    }
    private func cmsView(_ title: String, _ check: CMSCheck) -> some View {
        DisclosureGroup(title) {
            Text(check.status).font(.footnote)
            if let stage = check.evaluationStage { LabeledContent("Evaluation stage", value: stage) }
            LabeledContent("Digest algorithm", value: check.digestAlgorithm ?? "Unavailable")
            if let oid = check.digestOIDHex { LabeledContent("Digest OID bytes", value: oid) }
            if let oid = check.signatureOIDHex { LabeledContent("Signature OID bytes", value: oid) }
            if check.legacyDigest == true {
                Text("SHA-1 is collision-weak. A mathematical match does not establish modern signing security.").font(.caption).foregroundStyle(.orange)
            }
            LabeledContent("Content digest matches", value: yesNo(check.contentDigestMatches))
            LabeledContent("Signer signature matches", value: yesNo(check.signatureMatches))
            LabeledContent("Basic certificate trust", value: yesNo(check.basicCertificateTrust))
            if let match = check.signerMatchesProfileCertificate {
                LabeledContent("Signer listed in profile", value: yesNo(match))
            }
            Text(check.limitation).font(.caption).foregroundStyle(.secondary)
        }
    }
    private func yesNo(_ value: Bool?) -> String { value.map { $0 ? "Yes" : "No" } ?? "Unavailable" }
    private var researchSection: some View {
        Section("Research history") {
            Button { let report = makeReport(); store(report) } label: { Label("Save diagnostic snapshot", systemImage: "tray.and.arrow.down") }.disabled(busy || !historyAvailable)
            Button { importKind = .report; importing = true } label: { Label("Import earlier diagnostic JSON", systemImage: "doc.badge.plus") }.disabled(busy || !historyAvailable)
            Button { prepareReport(makeReport()) } label: { Label("Review diagnostic export", systemImage: "square.and.arrow.up") }.disabled(busy)
            if !historyStatus.isEmpty { Text(historyStatus).font(.footnote).foregroundStyle(.secondary) }
            if !reports.isEmpty {
                Picker("Comparison baseline", selection: $selectedBaseline) {
                    Text("None").tag(String?.none)
                    ForEach(reports) { r in Text("\(r.version) · \(displayDate(r.capturedAt))").tag(Optional(r.id)) }
                }
                if let base = reports.first(where: { $0.id == selectedBaseline }) {
                    let comparison = ResearchComparison.compare(base, makeReport())
                    DisclosureGroup("Compare baseline with current inspection") {
                        ForEach(comparison) { c in
                            VStack(alignment: .leading, spacing: 4) {
                                Text(c.field).font(.subheadline.weight(.medium))
                                Text("Before: \(c.before)").font(.caption).foregroundStyle(.secondary)
                                Text("Now: \(c.after)").font(.caption).foregroundStyle(c.changed ? Color.orange : Color.secondary)
                            }
                        }
                    }
                    Button("Export selected snapshot") { prepareReport(base) }
                }
                Text("\(reports.count) / \(ResearchStore.maxReports) local snapshots. Oldest snapshots are removed when the limit is reached.").font(.caption).foregroundStyle(.secondary)
            }
            if !reports.isEmpty || !historyAvailable { Button("Clear history", role: .destructive) { confirmClear = true } }
        }
    }
    private func displayDate(_ date: Date?) -> String { date?.formatted(date: .abbreviated, time: .shortened) ?? "Unavailable" }
    private func keysView(_ keys: [String]) -> some View {
        Group { if keys.isEmpty { Text("None") } else { ForEach(keys, id: \.self) { Text($0).font(.footnote.monospaced()).textSelection(.enabled) } } }
    }
    private func inspectSelf() {
        busy = true
        let profileURL = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision")
        let exe = Bundle.main.executableURL
        Task {
            let result = await Task.detached(priority: .userInitiated) { () -> (ProfileSummary?, String, SignatureSummary?, String) in
                var p: ProfileSummary?, s: SignatureSummary?
                var profileEntitlements: [String: Any]? = nil
                var ps = "No embedded profile found.", ss = "Executable unavailable."
                if let url = profileURL {
                    do {
                        p = try ProfileInspector.inspect(ResearchStore.boundedRead(url, limit: 8*1024*1024), source: "SignLab embedded profile") { profileEntitlements = $0 }
                        ps = "Profile metadata extracted; see separate limited CMS checks."
                    }
                    catch { ps = error.localizedDescription }
                }
                if let url = exe {
                    do {
                        let fingerprints = Set(p?.certificates?.compactMap(\.sha256) ?? [])
                        s = try ExecutableInspector.inspect(ResearchStore.boundedRead(url, limit: ExecutableInspector.maxBytes), developerCertificateFingerprints: fingerprints, profileEntitlements: profileEntitlements)
                        ss = "Static signature metadata extracted."
                    }
                    catch { ss = "Signature inspection unavailable: \(error.localizedDescription)" }
                }
                return (p, ps, s, ss)
            }.value
            profile = result.0; status = result.1; signature = result.2; signatureStatus = result.3; busy = false
            if remindersEnabled { refreshReminders(requestPermission: false) }
        }
    }
    private func inspectImported(_ url: URL) {
        busy = true
        Task {
            let result = await Task.detached(priority: .userInitiated) { () -> (ProfileSummary?, String) in
                let scoped = url.startAccessingSecurityScopedResource(); defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                do { return (try ProfileInspector.inspect(ResearchStore.boundedRead(url, limit: 8*1024*1024), source: "Imported profile"), "Imported profile metadata extracted; see separate limited CMS checks.") }
                catch { return (nil, error.localizedDescription) }
            }.value
            profile = result.0; status = result.1; busy = false
        }
    }
    private func makeReport() -> DiagnosticReport {
        let now = Date()
        var report = DiagnosticReport(schemaVersion: 16, capturedAt: now, osVersion: UIDevice.current.systemVersion, model: UIDevice.current.model, bundleIdentifier: bundleID, version: appVersion, profile: profile, profileStatus: status, device: device, signature: signature, signatureStatus: signatureStatus, persistenceMarker: persistenceMarker.isEmpty ? nil : persistenceMarker, persistenceMarkerCreatedAt: persistenceMarkerTime > 0 && !persistenceMarker.isEmpty ? Date(timeIntervalSince1970: persistenceMarkerTime) : nil)
        report.lifecycle = LifecycleInspector.inspect(profile, at: now)
        report.renewalComparison = RenewalInspector.compare(current: report, history: reports)
        report.signingHealth = SigningHealthInspector.inspect(report)
        report.reminderStatus = reminderStatus ?? ReminderStatus(enabled: remindersEnabled, status: remindersEnabled ? "Not refreshed" : "Disabled", scheduled: [])
        return report
    }
    private func store(_ report: DiagnosticReport) {
        guard historyAvailable else { return }
        let updated = ResearchStore.adding(report, to: reports)
        do { try ResearchStore.save(updated); reports = updated; historyStatus = "Snapshot saved." }
        catch { historyStatus = "Snapshot not saved: \(error.localizedDescription)" }
    }
    private func prepareReport(_ report: DiagnosticReport) {
        do {
            let data = try ResearchStore.encoder().encode(report)
            guard !data.isEmpty, let text = String(data: data, encoding: .utf8), !text.isEmpty else {
                throw ProfileError.invalid
            }
            // Ensure the exported bytes can be decoded as the expected report before presenting.
            _ = try ResearchStore.importReport(data)
            let id = UUID()
            let directory = FileManager.default.temporaryDirectory
                .appendingPathComponent("SignLab-Diagnostic-Exports", isDirectory: true)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            // Retain recent exports for the system share sheet; remove stale temporary exports.
            if let files = try? FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: [.contentModificationDateKey], options: [.skipsHiddenFiles]) {
                for file in files where file.pathExtension == "json" && file.lastPathComponent.hasPrefix("SignLab-Diagnostic-") {
                    if let date = try? file.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate,
                       Date().timeIntervalSince(date) > 86400 {
                        try? FileManager.default.removeItem(at: file)
                    }
                }
            }
            let file = directory.appendingPathComponent("SignLab-Diagnostic-\(id.uuidString).json")
            try data.write(to: file, options: .atomic)
            guard try Data(contentsOf: file) == data else { throw ProfileError.invalid }
            preparedExport = PreparedExport(id: id, text: text, fileURL: file, byteCount: data.count)
        } catch {
            historyStatus = "Report generation failed: \(error.localizedDescription)"
        }
    }
}
