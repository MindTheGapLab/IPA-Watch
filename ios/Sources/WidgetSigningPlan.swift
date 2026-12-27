#if IPA_WATCH_WIDGET_SIGNING
import Foundation

/// A conservative matcher for explicitly selected, Apple-issued profiles.
/// This is a preflight check; iOS still verifies the original profile on install.
enum WidgetSigningPlan {
    static let maxTargets = 12

    // Extensions share the same structural and provisioning rules. Do not
    // reject a valid Apple extension just because its point isn't in a small
    // list of familiar widgets. The installed OS still decides whether it
    // recognizes the point; entitlements must be explicitly profile-authorized.
    static func supportsExtensionPoint(_ value: String) -> Bool {
        value.hasPrefix("com.apple.") && !value.hasPrefix("com.apple.private.") &&
            validBundleIdentifier(value)
    }

    static func requiresNetworkExtensionPermission(_ point: String) -> Bool {
        point.hasPrefix("com.apple.networkextension.")
    }

    // This unsigned first-party build has its own app-group requirement in
    // the reviewed project, but no code-signature entitlement slot. Restore
    // only that declared group, and only for exact verified release bytes.
    // The match operation still requires both Apple profiles to grant it.
    static let keyReach106Size = 2_834_445
    static let keyReach106SHA256 = "50123663f2fe7e6b70129b27774b5957a67bce675f2c23a1bf36366e8eace771"

    static func knownPublisherEntitlements(target: Target, verifiedKeyReach106: Bool) throws -> Target {
        guard verifiedKeyReach106 else { return target }
        let expectedRoot = target.path == "/" && target.bundleID == "dev.keyreach.beta"
        let expectedKeyboard = target.path == "PlugIns/KeyReachKeyboard.appex" && target.bundleID == "dev.keyreach.beta.keyboard"
        guard expectedRoot || expectedKeyboard else { throw Failure.unsupportedLayout }
        let group = ["group.dev.keyreach.beta"]
        var entitlements = target.originalEntitlements
        if let original = entitlements["com.apple.security.application-groups"] {
            guard let groups = original as? [String], groups.contains(group[0]) else { throw Failure.unauthorizedEntitlement }
        } else {
            entitlements["com.apple.security.application-groups"] = group
        }
        return Target(path: target.path, bundleID: target.bundleID, originalEntitlements: entitlements)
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

        // UI-only diagnosis after a user imports a verified profile. This is
        // NOT a signing authorization decision: cert/team checks stay in allows().
        func coversCurrentScope(_ bundleID: String, now: Date) -> Bool {
            expiration > now && identifierRank(bundleID) > 0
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

    /// The ordinary whole-bundle signing engine takes exactly one user-
    /// selected, Apple-issued profile. It is not an installation guarantee:
    /// the device validates the final package and the profile's permissions.
    static func useExplicitTargetProfiles(hasExtensions: Bool, changedBundleID: Bool,
                                          preferSeparateProfiles: Bool) -> Bool {
        changedBundleID || (hasExtensions && preferSeparateProfiles)
    }

    static func ordinaryTargetsValid(root: Target, extensions: [Target]) -> Bool {
        guard root.path == "/", validBundleIdentifier(root.bundleID), extensions.count < maxTargets,
              Set(([root] + extensions).map(\.bundleID)).count == extensions.count + 1,
              Set(extensions.map(\.path)).count == extensions.count else { return false }
        return extensions.allSatisfy { target in
            let parts = target.path.split(separator: "/", omittingEmptySubsequences: false)
            return parts.count == 2 && parts[0] == "PlugIns" && parts[1].hasSuffix(".appex") &&
                parts[1] != ".appex" && validBundleIdentifier(target.bundleID) &&
                target.bundleID.hasPrefix(root.bundleID + ".")
        }
    }

    /// No custom entitlement overrides in ordinary signing. Confirm that
    /// the engine has emitted only the exact Apple profile permission set.
    static func ordinaryOutputMatches(_ signed: [String: Any], profile: Profile) -> Bool {
        NSDictionary(dictionary: profile.permissions).isEqual(to: signed)
    }

    struct Selection {
        let target: Target
        let profile: Profile
        let entitlements: [String: Any]
    }

    enum Failure: Error { case unsupportedLayout, inaccessibleEntitlements, incompatibleProfile, ambiguousProfile, unauthorizedEntitlement, unauthorizedTarget(String) }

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

    private static func selection(target: Target, selected: Profile) throws -> Selection {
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
                // Keep groups which are granted as-is; for groups scoped to the
                // original app team, try the corresponding selected-team group.
                // Do not grant wildcard permissions or silently remove groups.
                func granted(_ group: String) -> Bool {
                    grants.contains(group) || (group == identifier && grants.contains(selected.prefixes[0] + ".*"))
                }
                let oldPrefix = oldIdentifier.flatMap { $0.split(separator: ".", maxSplits: 1).first.map(String.init) }
                let adjusted = groups.map { group -> String in
                    if group == oldIdentifier { return identifier }
                    if granted(group) { return group }
                    if let oldPrefix, validIdentityPrefix(oldPrefix), group.hasPrefix(oldPrefix + ".") {
                        let updated = selected.prefixes[0] + String(group.dropFirst(oldPrefix.count))
                        if granted(updated) { return updated }
                    }
                    return group
                }
                guard adjusted.allSatisfy(granted) else { throw Failure.unauthorizedEntitlement }
                effective[name] = adjusted
            } else {
                guard exactValue(value, granted: grant) else { throw Failure.unauthorizedEntitlement }
                effective[name] = value
            }
        }
        return Selection(target: target, profile: selected, entitlements: effective)
    }

    /// Choose by both identifier and required capabilities, not merely a
    /// matching bundle ID. Keep the selected profile when it covers both.
    static func selectPrimary(target: Target, preferred: Profile, saved: [Profile],
                              certificate: Data, now: Date) throws -> Profile? {
        if preferred.allows(target.bundleID, cert: certificate, now: now),
           (try? selection(target: target, selected: preferred)) != nil { return preferred }
        let eligible = ([preferred] + saved.filter { $0.team == preferred.team && $0.path != preferred.path })
            .map { ($0, $0.matchRank(target.bundleID, cert: certificate, now: now)) }
            .filter { $0.1 > 0 }
        guard !eligible.isEmpty else { return nil }
        let authorized = eligible.filter { (try? selection(target: target, selected: $0.0)) != nil }
        guard let highest = authorized.map({ $0.1 }).max() else { throw Failure.unauthorizedEntitlement }
        let best = authorized.filter { $0.1 == highest }
        guard best.count == 1 else { throw Failure.ambiguousProfile }
        return best[0].0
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
            guard !eligible.isEmpty else { throw Failure.incompatibleProfile }
            let authorized = eligible.compactMap { try? selection(target: target, selected: $0) }
            guard let highest = authorized.map({ $0.profile.matchRank(target.bundleID, cert: certificate, now: now) }).max()
            else { throw Failure.unauthorizedTarget(target.bundleID) }
            let preferred = authorized.filter { $0.profile.matchRank(target.bundleID, cert: certificate, now: now) == highest }
            guard preferred.count == 1, let selected = preferred.first else { throw Failure.ambiguousProfile }
            return selected
        }
        return results
    }
}
#endif
