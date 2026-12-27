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
        if path != "/" {
            guard let settings = info["NSExtension"] as? [String: Any],
                  let point = settings["NSExtensionPointIdentifier"] as? String,
                  WidgetSigningPlan.supportsExtensionPoint(point) else {
                throw WidgetSigningError.layout
            }
        }
        let executable = folder.appendingPathComponent(name)
        let entitlements = try WidgetSignedExecutable.read(executable)
        return (.init(path: path, bundleID: id, originalEntitlements: entitlements), executable)
    }

    static func sign(app: URL, widgetPaths: [String], identity: URL, password: String,
                     primary: URL, additional: [URL], workspace: URL, replacementBundleID: String? = nil) throws {
        let originalBase = try readTarget(app, path: "/")
        let originalWidgets = try widgetPaths.sorted().map { try readTarget(app, path: $0) }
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
                bundleID: base.0.bundleID, preferred: selected, saved: saved, certificate: cert, now: now
            ) else {
                let reason = selected.whyIncompatible(base.0.bundleID, cert: cert, now: now) ?? .bundleIdentifier
                throw WidgetSigningError.primaryProfileMismatch(base.0.bundleID, reason, selected.diagnosticScope, saved.count)
            }
            main = applicable
        } catch WidgetSigningPlan.Failure.ambiguousProfile {
            throw WidgetSigningError.ambiguousProfile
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
            let signed = try WidgetSignedExecutable.read(index == 0 ? base.1 : widgets[index - 1].1)
            let finalInfo = try plist(boundedData(folder.appendingPathComponent("Info.plist"), limit: 524_288))
            guard finalInfo["CFBundleIdentifier"] as? String == row.target.bundleID,
                  actual == expected, NSDictionary(dictionary: row.entitlements).isEqual(to: signed),
                  FileManager.default.isReadableFile(atPath: folder.appendingPathComponent("_CodeSignature/CodeResources").path)
            else { throw WidgetSigningError.verification }
        }
    }
}
#endif
