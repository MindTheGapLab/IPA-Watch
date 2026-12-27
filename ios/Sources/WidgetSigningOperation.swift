#if IPA_WATCH_WIDGET_SIGNING
import Foundation
import Zsign

enum WidgetSigningError: Error {
    case layout
    case primaryProfileMismatch(String, WidgetSigningPlan.ProfileMismatch, String, Int)
    case missingWidgetProfile(String)
    case ambiguousProfile
    case invalidProfile
    case invalidIdentity
    case permissions(String)
    case signing
    case verification
}

enum WidgetSigningOperation {
    private static func plist(_ data: Data) throws -> [String: Any] {
        guard let value = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            throw WidgetSigningError.layout
        }
        return value
    }

    private static func boundedData(_ file: URL, limit: Int) throws -> Data {
        let v = try file.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
        guard v.isRegularFile == true, v.isSymbolicLink != true,
              let size = v.fileSize, size > 0, size <= limit else { throw WidgetSigningError.layout }
        return try Data(contentsOf: file)
    }

    private static func loadProfile(_ path: URL) throws -> WidgetSigningPlan.Profile {
        _ = try boundedData(path, limit: 4 * 1024 * 1024)
        guard let verified = Zsign.verifiedMobileProvision(path.path) else { throw WidgetSigningError.invalidProfile }
        return try .init(path: path.path, plist: plist(verified))
    }

    static func automaticPrimary(bundleID: String, preferred: URL, additional: [URL],
                                 identity: URL, password: String) throws -> URL {
        guard let certificate = Zsign.localP12Certificate(identity.path, password: password) else {
            throw WidgetSigningError.invalidIdentity
        }
        let main = try loadProfile(preferred)
        let saved = try additional.map(loadProfile)
        let now = Date()
        do {
            guard let profile = try WidgetSigningPlan.ordinarySignerInput(bundleID: bundleID, preferred: main,
                saved: saved, certificate: certificate, now: now) else {
                throw WidgetSigningError.primaryProfileMismatch(bundleID, main.whyIncompatible(bundleID, cert: certificate, now: now) ?? .bundleIdentifier,
                                                               main.diagnosticScope, saved.count)
            }
            return URL(fileURLWithPath: profile.path)
        } catch WidgetSigningPlan.Failure.ambiguousProfile { throw WidgetSigningError.ambiguousProfile }
    }

    static func savedProfileScopeDiagnostic(bundleID: String) throws -> (scopes: [String], matches: Bool) {
        let profiles = try WidgetProfileStore.paths().map(loadProfile)
        let scopes = Array(Set(profiles.map(\.diagnosticScope))).sorted()
        let now = Date()
        return (scopes, profiles.contains { $0.coversCurrentScope(bundleID, now: now) })
    }

    static func explicitBundleID(for profile: URL) throws -> String? {
        let scope = try loadProfile(profile).diagnosticScope
        return WidgetSigningPlan.validBundleIdentifier(scope) ? scope : nil
    }

    private static func readTarget(_ root: URL, path: String) throws -> (WidgetSigningPlan.Target, URL) {
        let folder = path == "/" ? root : root.appendingPathComponent(path, isDirectory: true)
        let info = try plist(boundedData(folder.appendingPathComponent("Info.plist"), limit: 524_288))
        guard let id = info["CFBundleIdentifier"] as? String, WidgetSigningPlan.validBundleIdentifier(id),
              let name = info["CFBundleExecutable"] as? String,
              !name.isEmpty, name != ".", name != "..", !name.contains("/"), !name.contains("\\"),
              !name.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains)
        else { throw WidgetSigningError.layout }
        var extensionPoint: String?
        if path != "/" {
            guard let settings = info["NSExtension"] as? [String: Any],
                  let point = settings["NSExtensionPointIdentifier"] as? String,
                  WidgetSigningPlan.supportsExtensionPoint(point) else {
                throw WidgetSigningError.layout
            }
            extensionPoint = point
        }
        let executable = folder.appendingPathComponent(name)
        let entitlements = try WidgetSignedExecutable.read(executable)
        // A privileged network extension must actually declare its permission;
        // the profile matcher will then require the Apple profile to grant it.
        if let extensionPoint, WidgetSigningPlan.requiresNetworkExtensionPermission(extensionPoint),
           (entitlements["com.apple.developer.networking.networkextension"] as? [String])?.isEmpty != false {
            throw WidgetSigningError.permissions(id)
        }
        return (.init(path: path, bundleID: id, originalEntitlements: entitlements), executable)
    }

    struct OrdinaryExtensionVerification {
        let target: WidgetSigningPlan.Target
        let executable: URL
    }

    /// The standard signer signs the whole bundle recursively. Before its
    /// normal call, embed the exact verified, user-selected profile in each
    /// extension's private staging directory; do not change any bundle ID
    /// or manufacture a provisioning profile/entitlement file.
    static func prepareOrdinaryExtensions(app: URL, widgetPaths: [String], profile: URL,
                                          identity: URL, password: String) throws -> [OrdinaryExtensionVerification] {
        guard let cert = Zsign.localP12Certificate(identity.path, password: password) else {
            throw WidgetSigningError.invalidIdentity
        }
        let verified = try loadProfile(profile)
        let root = try readTarget(app, path: "/")
        let extensions = try widgetPaths.sorted().map { try readTarget(app, path: $0) }
        guard WidgetSigningPlan.ordinaryTargetsValid(root: root.0, extensions: extensions.map { $0.0 }) else {
            throw WidgetSigningError.layout
        }
        let mismatch = verified.whyIncompatible(root.0.bundleID, cert: cert, now: Date())
        guard mismatch == nil || mismatch == .bundleIdentifier,
              verified.diagnosticScope != "unavailable" else { throw WidgetSigningError.invalidProfile }
        let original = try boundedData(profile, limit: 4 * 1024 * 1024)
        // Preserve the platform's permission boundary for privileged network
        // extensions: they must declare the capability and the profile must
        // actually grant those values. Never synthesize or escalate it.
        for target in [root] + extensions {
            let requested = target.0.originalEntitlements["com.apple.developer.networking.networkextension"]
            if let requested {
                guard let granted = verified.permissions["com.apple.developer.networking.networkextension"],
                      WidgetSigningPlan.exactValue(requested, granted: granted) else {
                    throw WidgetSigningError.permissions(target.0.bundleID)
                }
            }
        }
        for target in extensions {
            let folder = app.appendingPathComponent(target.0.path, isDirectory: true)
            try original.write(to: folder.appendingPathComponent("embedded.mobileprovision"),
                               options: [.atomic, .completeFileProtection])
        }
        return ([root] + extensions).map { .init(target: $0.0, executable: $0.1) }
    }

    static func verifyOrdinaryExtensions(app: URL, targets: [OrdinaryExtensionVerification],
                                         profile: URL) throws {
        let verified = try loadProfile(profile)
        let expected = try boundedData(profile, limit: 4 * 1024 * 1024)
        for row in targets {
            let folder = row.target.path == "/" ? app : app.appendingPathComponent(row.target.path, isDirectory: true)
            let info = try plist(boundedData(folder.appendingPathComponent("Info.plist"), limit: 524_288))
            let embedded = try boundedData(folder.appendingPathComponent("embedded.mobileprovision"), limit: 4 * 1024 * 1024)
            let signed = try WidgetSignedExecutable.read(row.executable, requireMainExecutableFlag: true)
            guard info["CFBundleIdentifier"] as? String == row.target.bundleID, embedded == expected,
                  WidgetSigningPlan.ordinaryOutputMatches(signed, profile: verified),
                  FileManager.default.isReadableFile(atPath: folder.appendingPathComponent("_CodeSignature/CodeResources").path)
            else { throw WidgetSigningError.verification }
        }
    }

    static func sign(app: URL, widgetPaths: [String], identity: URL, password: String,
                     primary: URL, additional: [URL], workspace: URL, replacementBundleID: String? = nil,
                     verifiedKeyReach106: Bool = false) throws {
        func original(_ path: String) throws -> (WidgetSigningPlan.Target, URL) {
            let result = try readTarget(app, path: path)
            return (try WidgetSigningPlan.knownPublisherEntitlements(target: result.0,
                                                                      verifiedKeyReach106: verifiedKeyReach106), result.1)
        }
        let originalBase = try original("/")
        let originalWidgets = try widgetPaths.sorted().map(original)
        if verifiedKeyReach106, originalWidgets.count != 1 { throw WidgetSigningError.layout }
        let base: (WidgetSigningPlan.Target, URL)
        let widgets: [(WidgetSigningPlan.Target, URL)]
        if let replacementBundleID {
            base = (try WidgetSigningPlan.retarget(originalBase.0, originalRoot: originalBase.0.bundleID, replacementRoot: replacementBundleID), originalBase.1)
            widgets = try originalWidgets.map {
                (try WidgetSigningPlan.retarget($0.0, originalRoot: originalBase.0.bundleID, replacementRoot: replacementBundleID), $0.1)
            }
        } else {
            base = originalBase
            widgets = originalWidgets
        }
        guard let cert = Zsign.localP12Certificate(identity.path, password: password) else { throw WidgetSigningError.invalidIdentity }
        let now = Date()
        let selected = try loadProfile(primary)
        let saved = try additional.map(loadProfile)
        let main: WidgetSigningPlan.Profile
        do {
            guard let applicable = try WidgetSigningPlan.selectPrimary(
                target: base.0, preferred: selected, saved: saved, certificate: cert, now: now
            ) else {
                let reason = selected.whyIncompatible(base.0.bundleID, cert: cert, now: now) ?? .bundleIdentifier
                throw WidgetSigningError.primaryProfileMismatch(base.0.bundleID, reason, selected.diagnosticScope, saved.count)
            }
            main = applicable
        } catch WidgetSigningPlan.Failure.ambiguousProfile {
            throw WidgetSigningError.ambiguousProfile
        } catch WidgetSigningPlan.Failure.unauthorizedEntitlement {
            throw WidgetSigningError.permissions(base.0.bundleID)
        }
        let more = saved.filter { $0.path != main.path }
        for widget in widgets {
            guard (more + [main]).contains(where: { $0.team == main.team && $0.allows(widget.0.bundleID, cert: cert, now: now) }) else {
                throw WidgetSigningError.missingWidgetProfile(widget.0.bundleID)
            }
        }
        let plan: [WidgetSigningPlan.Selection]
        do {
            plan = try WidgetSigningPlan.match(root: base.0, widgets: widgets.map { $0.0 }, primary: main,
                                               extra: more, certificate: cert, now: now, allowRootOnly: replacementBundleID != nil)
        } catch WidgetSigningPlan.Failure.ambiguousProfile {
            throw WidgetSigningError.ambiguousProfile
        } catch WidgetSigningPlan.Failure.unauthorizedEntitlement {
            throw WidgetSigningError.permissions(base.0.bundleID)
        } catch WidgetSigningPlan.Failure.unauthorizedTarget(let bundleID) {
            throw WidgetSigningError.permissions(bundleID)
        }
        // Only modify the private staging copy after every target has passed
        // Apple profile, identity, and entitlement preflight.
        if replacementBundleID != nil {
            let originals = [originalBase.0] + originalWidgets.map { $0.0 }
            guard originals.count == plan.count else { throw WidgetSigningError.layout }
            for (index, row) in plan.enumerated() {
                let original = originals[index]
                guard original.path == row.target.path else { throw WidgetSigningError.layout }
                let folder = row.target.path == "/" ? app : app.appendingPathComponent(row.target.path, isDirectory: true)
                let infoURL = folder.appendingPathComponent("Info.plist")
                var info = try plist(boundedData(infoURL, limit: 524_288))
                guard info["CFBundleIdentifier"] as? String == original.bundleID else { throw WidgetSigningError.layout }
                info["CFBundleIdentifier"] = row.target.bundleID
                let output = try PropertyListSerialization.data(fromPropertyList: info, format: .binary, options: 0)
                try output.write(to: infoURL, options: [.atomic, .completeFileProtection])
            }
        }
        let plistPaths = try plan.enumerated().map { index, row in
            let file = workspace.appendingPathComponent("SigningTarget-\(index).plist")
            let data = try PropertyListSerialization.data(fromPropertyList: row.entitlements, format: .xml, options: 0)
            try data.write(to: file, options: [.atomic, .completeFileProtection])
            return file.path
        }
        guard Zsign.signWithExplicitProfiles(app: app.path, key: identity.path, password: password,
                                            targets: plan.map(\.target.path), profiles: plan.map(\.profile.path),
                                            entitlements: plistPaths) else { throw WidgetSigningError.signing }
        for (index, row) in plan.enumerated() {
            let folder = row.target.path == "/" ? app : app.appendingPathComponent(row.target.path, isDirectory: true)
            let actual = try boundedData(folder.appendingPathComponent("embedded.mobileprovision"), limit: 4 * 1024 * 1024)
            let expected = try boundedData(URL(fileURLWithPath: row.profile.path), limit: 4 * 1024 * 1024)
            let signed = try WidgetSignedExecutable.read(index == 0 ? base.1 : widgets[index - 1].1,
                                                         requireMainExecutableFlag: true)
            let finalInfo = try plist(boundedData(folder.appendingPathComponent("Info.plist"), limit: 524_288))
            guard finalInfo["CFBundleIdentifier"] as? String == row.target.bundleID,
                  actual == expected, NSDictionary(dictionary: row.entitlements).isEqual(to: signed),
                  FileManager.default.isReadableFile(atPath: folder.appendingPathComponent("_CodeSignature/CodeResources").path)
            else { throw WidgetSigningError.verification }
        }
    }
}
#endif
