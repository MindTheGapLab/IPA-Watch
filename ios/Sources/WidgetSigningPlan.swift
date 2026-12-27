#if IPA_WATCH_WIDGET_SIGNING
import Foundation

/// A conservative matcher for explicitly selected, Apple-issued profiles.
/// This is a preflight check; iOS still verifies the original profile on install.
enum WidgetSigningPlan {
    static let maxTargets = 12

    // Only self-contained, non-privileged extension types tested by this signer.
    // This allowlist does not grant any entitlements or bypass profile verification.
    static func supportsExtensionPoint(_ value: String) -> Bool {
        switch value {
        case "com.apple.widgetkit-extension", "com.apple.share-services": return true
        default: return false
        }
    }

    struct Target {
        let path: String
        let bundleID: String
        let originalEntitlements: [String: Any]
    }
    enum ProfileMismatch: Equatable {
        case expired, certificate, team, bundleIdentifier
    }

    struct Profile {
        let path: String
        let teams: [String]
        let prefixes: [String]
        let certificates: [Data]
        let expiration: Date
        let permissions: [String: Any]

        init(path: String, plist: [String: Any]) throws {
            guard let teams = plist["TeamIdentifier"] as? [String], teams.count == 1,
                  let prefixes = plist["ApplicationIdentifierPrefix"] as? [String], prefixes.count == 1,
                  let certificates = plist["DeveloperCertificates"] as? [Data], !certificates.isEmpty,
                  let expires = plist["ExpirationDate"] as? Date,
                  let platform = plist["Platform"] as? [String], platform.contains("iOS"),
                  let permissions = plist["Entitlements"] as? [String: Any],
                  let team = teams.first, let prefix = prefixes.first,
                  WidgetSigningPlan.validIdentityPrefix(team), WidgetSigningPlan.validIdentityPrefix(prefix)
            else { throw Failure.incompatibleProfile }
            self.path = path
            self.teams = teams
            self.prefixes = prefixes
            self.certificates = certificates
            self.expiration = expires
            self.permissions = permissions
        }

        var team: String { teams[0] }

        func exactIdentifier(_ bundleID: String) -> String { prefixes[0] + "." + bundleID }

        func whyIncompatible(_ bundleID: String, cert: Data, now: Date) -> ProfileMismatch? {
            if expiration <= now { return .expired }
            if !certificates.contains(cert) { return .certificate }
            if permissions["com.apple.developer.team-identifier"] as? String != team { return .team }
            return identifierRank(bundleID) == 0 ? .bundleIdentifier : nil
        }

        func matchRank(_ bundleID: String, cert: Data, now: Date) -> Int {
            guard whyIncompatible(bundleID, cert: cert, now: now) == nil else { return 0 }
            return identifierRank(bundleID)
        }

        // Local diagnostic only; does not participate in authorization decisions.
        var diagnosticScope: String {
            guard let identifier = permissions["application-identifier"] as? String,
                  identifier.hasPrefix(prefixes[0] + ".") else { return "unavailable" }
            let scope = String(identifier.dropFirst(prefixes[0].count + 1))
            guard !scope.isEmpty, scope.utf8.count <= 255,
                  scope.utf8.allSatisfy({ (65...90).contains($0) || (97...122).contains($0) ||
                    (48...57).contains($0) || $0 == 45 || $0 == 46 || $0 == 42 })
            else { return "unavailable" }
            return scope
        }

        private func identifierRank(_ bundleID: String) -> Int {
            guard let identifier = permissions["application-identifier"] as? String else { return 0 }
            let target = exactIdentifier(bundleID)
            if identifier == target { return 10_000 }
            guard identifier.hasPrefix(prefixes[0] + "."), identifier.hasSuffix(".*"),
                  identifier.filter({ $0 == "*" }).count == 1 else { return 0 }
            let scope = String(identifier.dropLast())
            return target.hasPrefix(scope) && target.count > scope.count ? scope.count : 0
        }

        func allows(_ bundleID: String, cert: Data, now: Date) -> Bool {
            matchRank(bundleID, cert: cert, now: now) > 0
        }
    }

    /// Prefer the explicit profile if it is eligible. Otherwise consult only saved
    /// Apple-verified profiles in the same team and bound to the same signing identity.
    static func selectPrimary(bundleID: String, preferred: Profile, saved: [Profile],
                              certificate: Data, now: Date) throws -> Profile? {
        if preferred.allows(bundleID, cert: certificate, now: now) { return preferred }
        let eligible = saved
            .filter { $0.team == preferred.team && $0.path != preferred.path }
            .map { ($0, $0.matchRank(bundleID, cert: certificate, now: now)) }
            .filter { $0.1 > 0 }
        guard let highest = eligible.map({ $0.1 }).max() else { return nil }
        let best = eligible.filter { $0.1 == highest }
        guard best.count == 1 else { throw Failure.ambiguousProfile }
        return best[0].0
    }

    // Only selects input for the existing ordinary root-only signer. This is
    // not an entitlement/installation authorization decision. The profile
    // must be Apple-verified and bound to the selected certificate; iOS still
    // validates eligibility. Widget and explicit retarget plans remain strict.
    static func ordinarySignerInput(bundleID: String, preferred: Profile, saved: [Profile],
                                    certificate: Data, now: Date) throws -> Profile? {
        if let matching = try selectPrimary(bundleID: bundleID, preferred: preferred, saved: saved,
                                            certificate: certificate, now: now) { return matching }
        if preferred.whyIncompatible(bundleID, cert: certificate, now: now) == .bundleIdentifier { return preferred }
        return nil
    }

    struct Selection {
        let target: Target
        let profile: Profile
        let entitlements: [String: Any]
    }

    enum Failure: Error { case unsupportedLayout, inaccessibleEntitlements, incompatibleProfile, ambiguousProfile, unauthorizedEntitlement }

    static func validIdentityPrefix(_ value: String) -> Bool {
        value.utf8.count == 10 && value.utf8.allSatisfy { (65...90).contains($0) || (48...57).contains($0) }
    }

    static func validBundleIdentifier(_ value: String) -> Bool {
        let components = value.split(separator: ".", omittingEmptySubsequences: false)
        return value.utf8.count <= 255 && components.count >= 2 && components.allSatisfy {
            !$0.isEmpty && $0.utf8.allSatisfy { (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
        }
    }

    static func exactValue(_ required: Any, granted: Any) -> Bool {
        if let required = required as? [String], let granted = granted as? [String] {
            return required.allSatisfy(granted.contains)
        }
        guard let x = try? PropertyListSerialization.data(fromPropertyList: ["value": required], format: .binary, options: 0),
              let y = try? PropertyListSerialization.data(fromPropertyList: ["value": granted], format: .binary, options: 0)
        else { return false }
        return x == y
    }

    static func retarget(_ target: Target, originalRoot: String, replacementRoot: String) throws -> Target {
        guard validBundleIdentifier(originalRoot), validBundleIdentifier(replacementRoot),
              validBundleIdentifier(target.bundleID) else { throw Failure.unsupportedLayout }
        let next: String
        if target.path == "/" {
            guard target.bundleID == originalRoot else { throw Failure.unsupportedLayout }
            next = replacementRoot
        } else {
            guard target.bundleID.hasPrefix(originalRoot + ".") else { throw Failure.unsupportedLayout }
            next = replacementRoot + String(target.bundleID.dropFirst(originalRoot.count))
        }
        guard validBundleIdentifier(next) else { throw Failure.unsupportedLayout }
        var entitlements = target.originalEntitlements
        if let value = entitlements["application-identifier"] {
            guard let oldID = value as? String else { throw Failure.unauthorizedEntitlement }
            let parts = oldID.split(separator: ".", maxSplits: 1)
            guard parts.count == 2, validIdentityPrefix(String(parts[0])),
                  parts[1] == Substring(target.bundleID) else { throw Failure.unauthorizedEntitlement }
            let newID = String(parts[0]) + "." + next
            entitlements["application-identifier"] = newID
            if let groups = entitlements["keychain-access-groups"] as? [String] {
                entitlements["keychain-access-groups"] = groups.map { $0 == oldID ? newID : $0 }
            }
        }
        // Other entitlements, including app groups, remain intact and must be
        // granted by the chosen Apple profile. Nothing is silently stripped.
        return Target(path: target.path, bundleID: next, originalEntitlements: entitlements)
    }

    static func match(root: Target, widgets: [Target], primary: Profile, extra: [Profile], certificate: Data, now: Date = Date(), allowRootOnly: Bool = false) throws -> [Selection] {
        guard (allowRootOnly || !widgets.isEmpty), widgets.count < maxTargets,
              root.path == "/", validBundleIdentifier(root.bundleID),
              Set(([root] + widgets).map(\.bundleID)).count == widgets.count + 1,
              Set(widgets.map(\.path)).count == widgets.count else { throw Failure.unsupportedLayout }
        let results = try ([root] + widgets).map { target -> Selection in
            if target.path != "/" {
                let p = target.path.split(separator: "/", omittingEmptySubsequences: false)
                guard p.count == 2, p[0] == "PlugIns", p[1].hasSuffix(".appex"),
                      validBundleIdentifier(target.bundleID), target.bundleID.hasPrefix(root.bundleID + ".") else {
                    throw Failure.unsupportedLayout
                }
            }
            let pool = target.path == "/" ? [primary] : extra + [primary]
            let eligible = pool.filter { $0.team == primary.team && $0.allows(target.bundleID, cert: certificate, now: now) }
            guard let highest = eligible.map({ $0.matchRank(target.bundleID, cert: certificate, now: now) }).max()
            else { throw Failure.incompatibleProfile }
            let preferred = eligible.filter { $0.matchRank(target.bundleID, cert: certificate, now: now) == highest }
            guard preferred.count == 1, let selected = preferred.first else { throw Failure.ambiguousProfile }
            let allowed = selected.permissions
            let identifier = selected.exactIdentifier(target.bundleID)
            var effective: [String: Any] = ["application-identifier": identifier, "com.apple.developer.team-identifier": selected.team]
            let oldIdentifier = target.originalEntitlements["application-identifier"] as? String
            if let oldIdentifier {
                let parts = oldIdentifier.split(separator: ".", maxSplits: 1)
                guard parts.count == 2, validIdentityPrefix(String(parts[0])),
                      parts[1] == Substring(target.bundleID) else { throw Failure.unauthorizedEntitlement }
            } else if target.originalEntitlements["application-identifier"] != nil {
                throw Failure.unauthorizedEntitlement
            }
            for (name, value) in target.originalEntitlements {
                if name == "application-identifier" { continue }
                if name == "com.apple.developer.team-identifier" {
                    guard let v = value as? String, validIdentityPrefix(v) else { throw Failure.unauthorizedEntitlement }
                    continue
                }
                guard let grant = allowed[name] else { throw Failure.unauthorizedEntitlement }
                if name == "keychain-access-groups", let groups = value as? [String], let grants = grant as? [String] {
                    let adjusted = groups.map { $0 == oldIdentifier ? identifier : $0 }
                    guard adjusted.allSatisfy({ group in
                        grants.contains(group) || (group == identifier && grants.contains(selected.prefixes[0] + ".*"))
                    }) else { throw Failure.unauthorizedEntitlement }
                    effective[name] = adjusted
                } else {
                    guard exactValue(value, granted: grant) else { throw Failure.unauthorizedEntitlement }
                    effective[name] = value
                }
            }
            return Selection(target: target, profile: selected, entitlements: effective)
        }
        return results
    }
}
#endif
