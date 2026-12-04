# SignLab 0.0.3

Native iOS signing research application. Developed by Illusionz131.

## Read-only research modules
- Device: hardware model, OS build description, architecture and memory.
- Provisioning: existing profile extraction and import, inferred classification, UUID, duration and entitlement keys.
- Certificate: X.509 validity dates, issuer CN, SHA-256 fingerprint and local basic X.509 trust evaluation with network fetching disabled. Individual certificate trust is not CMS authentication or application trust.
- Signature: bounded inspection of the installed SignLab executable (thin 64-bit Mach-O), presence of code-signature container, XML entitlement keys when available, DER entitlement presence and full executable SHA-256. Static metadata is not cryptographic signature verification or effective runtime entitlements.
- Research history: local atomic JSON store, up to 30 snapshots, manual capture, schema-1/2 import, compare baseline against current inspection, export, clear history.

No account credentials, signing, pairing, renewal, modification of binaries, device UDIDs, raw certificate blobs or raw entitlement values are required. Diagnostic exports may contain profile names, bundle identifiers, profile UUIDs and certificate fingerprints; review before sharing. Imported profiles are labelled separately from SignLab's executable metadata. No IPA import yet. No claim of persistent signing or system-level access.

## Build
Copy the repository files into the existing GitHub repository, preserving paths. The workflow uses macos-15-intel and selects the latest installed stable Xcode. Tests run before XcodeGen and unsigned ARM64 compilation. The artifact contains SignLab-0.0.3.ipa. Sign with your normal signing app, keeping the existing app's effective bundle identity to preserve its sandbox if possible.

## First experiment
Before renewing, keep the 0.0.1 JSON report outside the app. In 0.0.3 inspect SignLab, import the old JSON, select it as baseline, save a new snapshot and export the current diagnostic JSON. Reinstallation or signing identity changes may reset the sandbox, so save exported reports externally.

## Validation
Portable parser and comparison tests and Swift parsing run locally. Apple framework trust/hash behavior, SwiftUI type checking, IPA packaging and physical-device operation require GitHub Actions/iOS validation.

## 0.0.3 additions
Read-only primary CodeDirectory SHA-256 or truncated SHA-256 code-page consistency for supported contiguous layouts; checks only declared file bytes, not CMS trust, resource seals, alternate directories, or system policy. Unsupported layouts are not verified. Profile SHA-256 and explicit random app-local persistence marker are included in schema 3 exports. Existing schema 1 and 2 imports and local history remain supported. The marker is a user-created test value, not a device identifier. Use the same IPA for a normal renewal and compare exports made before and after, without deleting the app. Full CMS verification, DER entitlement value decoding, and external IPA inspection are deferred.

## 0.0.4
Primary and alternate CodeDirectory code-page consistency checks now support SHA-1 (legacy inspection only), SHA-256, truncated SHA-256, and SHA-384 for supported layouts. Embedded XML and DER entitlement blob hashes are compared with declared slots when available; no raw entitlement values are exported. Schema 4 remains backward compatible with schemas 1–3. No CMS signature verification, certificate chain completion, DER value decoding, executable modification, or signing-policy changes. Preserve the original 0.0.3 IPA for its controlled renewal experiment before installing this version.

## 0.0.5
Adds offline basic X.509 chain diagnostics using the system trust evaluator with network fetching disabled and unchanged default trust anchors. Records error domain/code, chain length, and bounded issuer/validity/fingerprint metadata. Separately inventories unverified provisioning CMS CertificateSet choices; does not establish signer identity or authenticate CMS. Schema 5 accepts previous schemas. No signing or policy modifications.

## 0.0.6
Displays the platform's descriptive trust error and bounded metadata (issuer, validity and SHA-256) of up to 16 unverified X.509 entries in the provisioning CMS certificate inventory. No certificates are installed, no trust anchors or policies are changed, and no CMS authenticity is claimed. Schema 6 imports earlier reports.

## 0.0.7
Adds read-only bounded certificate inventory for the executable's CMS signature, separate from provisioning CMS and developer certificate lists. Displays issuer, validity, fingerprints and informational fingerprint intersection for the installed app. Does not identify or authenticate the signer, modify trust settings, or verify CMS authenticity. Schema 7 accepts previous reports. No signing or policy changes.

## 0.0.8
Adds a separate, read-only basic X.509 comparison for developer certificates matching the embedded profile by fingerprint. The executable CMS certificate entries serve only as untrusted in-memory chain candidates. System default trust anchors remain unchanged, network fetching remains disabled, and no certificates are installed. Results do not authenticate the CMS signer, validate executable launch authorization, or change signing behavior. Schema 8 accepts prior reports. The original leaf-only trust evaluation remains intact for comparison.

## 0.0.9
Adds read-only, in-memory comparison of the installed app's embedded profile and XML entitlement property-list values. Reports names and exact equality status, never raw values. Differences may be legitimate; this is not entitlement authorization, wildcard evaluation, DER decoding or CMS verification. Schema 9 accepts earlier reports. Preserve the same IPA for a controlled legitimate renewal experiment.

## 0.0.10
Adds exact SHA-256 fingerprints of bytes preceding the executable signature region and of the signature region itself, plus byte counts before and after that region. These read-only diagnostics distinguish region changes during normal renewal without normalizing or modifying Mach-O headers. Schema 10 supports earlier reports. Same-IPA renewal may change headers as well as signature bytes. No CMS authenticity or permanent signing claims.

## 0.0.11
Adds a date-only lifecycle simulation with seven fixed scenarios around profile expiration, actual metadata date status, and automatic comparison with a previous distinct embedded-profile snapshot (same app version preferred). Exports schema 11 with optional lifecycle and renewal evidence, preserving compatibility with earlier reports. Simulation does not modify the device clock, pass simulated dates to trust APIs, renew profiles, or test iOS launch enforcement. Imported reports remain unverified; comparison of matching versions does not independently prove identical IPA input. CMS authenticity verification and DER value decoding are deferred. Retain 0.0.10 and its exported baseline if conducting genuine expiry research; installing any newly signed update can reset that experiment.

## 0.0.12
Adds a read-only signing-health overview and optional local notifications at 48, 24 and 2 hours before the installed SignLab profile expires. Reminders are disabled by default, require iOS permission, and refresh when the user reinspects the installed profile. Imported or simulated profile dates never trigger scheduling. The export includes the most recent confirmed pending reminder schedule and independent health checks (schema 12). No automatic signing, renewal, device configuration or launch authorization verdict. CMS authentication and DER entitlement value decoding remain deferred.

## 0.0.13
Read-only inspection of supported executable DER entitlement dictionaries with exact XML comparison, plus detection and byte count of the nested DER-Encoded-Profile. Bounded parsing rejects unsupported/malformed values without disturbing existing inspection results; raw values are never exported. Schema 13 retains earlier report compatibility. Neither CMS authenticity nor the nested DER profile contents are verified. No private APIs or signing changes. Format reference: https://assets.mooncakes.io/assets/caassien/machscope%400.8.0/plist.mbt.html . Apple context: https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles .

## 0.0.14
Adds a bounded single-signer DER CMS check for attached outer and nested provisioning payloads and detached primary CodeDirectory content. Uses RFC 5652 signed attributes, SHA-2 digests and public Security signature verification APIs. Signer identification uses exact issuer and serial matching. Reports digest consistency, mathematical signature verification, default offline basic certificate trust and profile certificate fingerprint matching separately. Unsupported cases return not evaluated. No custom anchors, network checks, Apple-specific authorization decisions or signature modification. Alternate CodeDirectory CMS binding is not checked. Schema 14 remains backward compatible. CI generates disposable self-signed CMS fixtures, including mismatched payload and modified signature tests.

## 0.0.15
Adds privacy-preserving CMS evaluation-stage diagnostics to identify which supported parsing or verification step was reached. Does not relax parser validation, change signature checks or export raw identifiers, payloads or signatures. Updates stale verification summaries to refer to the separate limited CMS results. Schema 15 remains backward compatible. The outer provisioning CMS is still unevaluated in the 0.0.14 device report; these diagnostics do not claim to fix that encoding or establish iOS authorization.

## 0.0.16
Adds read-only historical RSA PKCS#1 v1.5 SHA-1 CMS signature checks, explicitly marked collision-weak. Records digest and signature OID value bytes even when the algorithm is unsupported. SHA-1 is not recommended for new signatures and does not change system trust or authorization policy. Includes a disposable SHA-1 CMS test and corrupt-signature rejection test. Schema 16 preserves prior report compatibility. The outer profile's actual algorithm was not identified in 0.0.15; SHA-1 support is a hypothesis to test, not a proven fix.
