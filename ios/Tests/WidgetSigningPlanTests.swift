#if IPA_WATCH_WIDGET_SIGNING
import Foundation
import XCTest
@testable import IPAWatch

final class WidgetSigningPlanTests: XCTestCase {
    let cert = Data([1, 2, 3])
    let date = Date(timeIntervalSince1970: 1_800_000_000)
    let team = "TEAM123456"
    func profile(_ id: String, _ groups: [String] = [], team: String? = nil, cert: Data? = nil, expire: Bool = false) throws -> WidgetSigningPlan.Profile {
        let permittedTeam = team ?? self.team
        return try .init(path: id, plist: [
            "TeamIdentifier": [permittedTeam], "ApplicationIdentifierPrefix": [permittedTeam],
            "DeveloperCertificates": [cert ?? self.cert], "Platform": ["iOS"],
            "ExpirationDate": date.addingTimeInterval(expire ? -100 : 100),
            "Entitlements": ["application-identifier": permittedTeam + "." + id,
                             "com.apple.developer.team-identifier": permittedTeam,
                             "com.apple.security.application-groups": groups] as [String: Any]
        ])
    }
    let app = WidgetSigningPlan.Target(path: "/", bundleID: "org.ipawatch.fixture", originalEntitlements: [:])
    var widget: WidgetSigningPlan.Target {
        .init(path: "PlugIns/Fixture.appex", bundleID: app.bundleID + ".widgets",
              originalEntitlements: ["com.apple.security.application-groups": ["group.fixture.shared"]])
    }
    func select(_ extras: [WidgetSigningPlan.Profile], widget: WidgetSigningPlan.Target? = nil) throws -> [WidgetSigningPlan.Selection] {
        try WidgetSigningPlan.match(root: app, widgets: [widget ?? self.widget], primary: profile(app.bundleID),
                                    extra: extras, certificate: cert, now: date)
    }
    func testMatchesExplicitProfilesAndKeepsOnlyRequestedGroups() throws {
        let selected = try select([profile(widget.bundleID, ["group.fixture.shared", "group.extra"])])
        XCTAssertEqual(selected.map(\.target.bundleID), [app.bundleID, widget.bundleID])
        XCTAssertEqual(selected.last?.entitlements["com.apple.security.application-groups"] as? [String], ["group.fixture.shared"])
    }
    func testMissingWrongExpiredAndAmbiguousProfilesAreDenied() throws {
        let candidate = try profile(widget.bundleID, ["group.fixture.shared"])
        XCTAssertThrowsError(try select([]))
        XCTAssertThrowsError(try select([profile("not." + widget.bundleID, ["group.fixture.shared"])]))
        XCTAssertThrowsError(try select([profile("org.ipawatch.unrelated.*", ["group.fixture.shared"])]))
        XCTAssertThrowsError(try select([profile(widget.bundleID, ["group.fixture.shared"], team: "WRNG123456")]))
        XCTAssertThrowsError(try select([profile(widget.bundleID, ["group.fixture.shared"], cert: Data([0]))]))
        XCTAssertThrowsError(try select([profile(widget.bundleID, ["group.fixture.shared"], expire: true)]))
        XCTAssertThrowsError(try select([candidate, candidate]))
    }
    func testAppleWildcardOnlyAppliesToItsPrefixAndExpandsExactIdentifier() throws {
        let selected = try select([profile("org.ipawatch.fixture.*", ["group.fixture.shared"])])
        XCTAssertEqual(selected.last?.entitlements["application-identifier"] as? String, team + "." + widget.bundleID)
        XCTAssertThrowsError(try select([profile("org.ipawatch.fixtur.*", ["group.fixture.shared"])]))
    }

    func testSupportedShareExtensionKeepsItsProfileAndEntitlements() throws {
        XCTAssertTrue(WidgetSigningPlan.supportsExtensionPoint("com.apple.share-services"))
        XCTAssertTrue(WidgetSigningPlan.supportsExtensionPoint("com.apple.widgetkit-extension"))
        XCTAssertFalse(WidgetSigningPlan.supportsExtensionPoint("com.apple.networkextension.packet-tunnel"))
        XCTAssertFalse(WidgetSigningPlan.supportsExtensionPoint("invalid"))
        let share = WidgetSigningPlan.Target(path: "PlugIns/Share.appex", bundleID: app.bundleID + ".share",
            originalEntitlements: ["com.apple.security.application-groups": ["group.fixture.shared"]])
        let actual = try select([profile(share.bundleID, ["group.fixture.shared"])], widget: share)
        XCTAssertEqual(actual.last?.profile.path, share.bundleID)
        XCTAssertEqual(actual.last?.entitlements["com.apple.security.application-groups"] as? [String], ["group.fixture.shared"])
        XCTAssertThrowsError(try select([profile(share.bundleID, ["group.other"])], widget: share))
    }

    func testPrimaryProfileDiagnosticsKeepTheSameDenials() throws {
        XCTAssertEqual(try profile(app.bundleID, expire: true).whyIncompatible(app.bundleID, cert: cert, now: date), .expired)
        XCTAssertEqual(try profile(app.bundleID, cert: Data([0])).whyIncompatible(app.bundleID, cert: cert, now: date), .certificate)
        XCTAssertEqual(try profile("org.other.app").whyIncompatible(app.bundleID, cert: cert, now: date), .bundleIdentifier)
        XCTAssertNil(try profile("*").whyIncompatible(app.bundleID, cert: cert, now: date))
        let inconsistent = try WidgetSigningPlan.Profile(path: "fixture", plist: [
            "TeamIdentifier": [team], "ApplicationIdentifierPrefix": [team],
            "DeveloperCertificates": [cert], "Platform": ["iOS"], "ExpirationDate": date.addingTimeInterval(1),
            "Entitlements": ["application-identifier": team + "." + app.bundleID,
                             "com.apple.developer.team-identifier": "WRNG123456"]
        ])
        XCTAssertEqual(inconsistent.whyIncompatible(app.bundleID, cert: cert, now: date), .team)
        XCTAssertFalse(inconsistent.allows(app.bundleID, cert: cert, now: date))
    }

    func testAutomaticPrimaryKeepsEligibleSelectionOrUsesOnlyMatchingSameTeamProfiles() throws {
        let current = try profile("org.ipawatch.unrelated")
        let exact = try profile(app.bundleID)
        let wildcard = try profile("org.ipawatch.*")
        let wrongTeam = try profile(app.bundleID, team: "WRNG123456")
        let wrongCertificate = try profile(app.bundleID, cert: Data([0]))
        let expired = try profile(app.bundleID, expire: true)
        func choose(_ preferred: WidgetSigningPlan.Profile, _ saved: [WidgetSigningPlan.Profile]) throws -> String? {
            try WidgetSigningPlan.selectPrimary(bundleID: app.bundleID, preferred: preferred,
                                                saved: saved, certificate: cert, now: date)?.path
        }
        XCTAssertEqual(try choose(current, [wildcard, exact]), exact.path)
        XCTAssertEqual(try choose(wildcard, [exact]), wildcard.path)
        XCTAssertNil(try choose(current, [wrongTeam, wrongCertificate, expired]))
        XCTAssertThrowsError(try choose(current, [exact, exact]))
    }

    func testDiagnosticScopeDoesNotExposeTeamOrAlterAuthorization() throws {
        let exact = try profile(app.bundleID)
        let wildcard = try profile("*")
        let unrelated = try profile("org.other.app")
        XCTAssertEqual(exact.diagnosticScope, app.bundleID)
        XCTAssertEqual(wildcard.diagnosticScope, "*")
        XCTAssertEqual(unrelated.diagnosticScope, "org.other.app")
        XCTAssertFalse(unrelated.allows(app.bundleID, cert: cert, now: date))
        XCTAssertTrue(wildcard.allows(app.bundleID, cert: cert, now: date))
    }

    func testAuthorizedBundleIDRetargetingPreservesEntitlementChecks() throws {
        let oldID = "org.ipawatch.fixture"
        let newID = "org.ipawatch.sandbox"
        let original = WidgetSigningPlan.Target(path: "/", bundleID: oldID,
            originalEntitlements: ["application-identifier": team + "." + oldID,
                                   "com.apple.security.application-groups": ["group.fixture.shared"]])
        let root = try WidgetSigningPlan.retarget(original, originalRoot: oldID, replacementRoot: newID)
        XCTAssertEqual(root.bundleID, newID)
        let correct = try profile(newID, ["group.fixture.shared", "group.extra"])
        let result = try WidgetSigningPlan.match(root: root, widgets: [], primary: correct, extra: [],
                                                 certificate: cert, now: date, allowRootOnly: true)
        XCTAssertEqual(result.count, 1)
        XCTAssertEqual(result.first?.entitlements["application-identifier"] as? String, team + "." + newID)
        XCTAssertEqual(result.first?.entitlements["com.apple.security.application-groups"] as? [String], ["group.fixture.shared"])
        XCTAssertThrowsError(try WidgetSigningPlan.match(root: root, widgets: [], primary: profile(oldID, ["group.fixture.shared"]),
                                                        extra: [], certificate: cert, now: date, allowRootOnly: true))
        XCTAssertThrowsError(try WidgetSigningPlan.match(root: root, widgets: [], primary: profile(newID, ["group.other"]),
                                                        extra: [], certificate: cert, now: date, allowRootOnly: true))
        XCTAssertThrowsError(try WidgetSigningPlan.match(root: root, widgets: [], primary: correct,
                                                        extra: [], certificate: cert, now: date))
        let renamedWidget = try WidgetSigningPlan.retarget(widget, originalRoot: oldID, replacementRoot: newID)
        XCTAssertEqual(renamedWidget.bundleID, newID + ".widgets")
        XCTAssertThrowsError(try WidgetSigningPlan.match(root: root, widgets: [renamedWidget], primary: correct,
                                                        extra: [], certificate: cert, now: date, allowRootOnly: true))
        XCTAssertEqual(try WidgetSigningPlan.match(root: root, widgets: [renamedWidget], primary: correct,
                      extra: [profile(renamedWidget.bundleID, ["group.fixture.shared"])],
                      certificate: cert, now: date, allowRootOnly: true).count, 2)
        XCTAssertThrowsError(try WidgetSigningPlan.retarget(original, originalRoot: oldID, replacementRoot: "*"))
        let malformed = WidgetSigningPlan.Target(path: "/", bundleID: oldID,
            originalEntitlements: ["application-identifier": team + ".org.unrelated.app"])
        XCTAssertThrowsError(try WidgetSigningPlan.retarget(malformed, originalRoot: oldID, replacementRoot: newID))
    }

    func testOrdinarySignerPreservesLegacyInputWithoutRetargetingOrWeakeningStrictPlan() throws {
        let original = try profile("org.ipawatch.unrelated")
        let exact = try profile(app.bundleID)
        let expired = try profile("org.ipawatch.unrelated", expire: true)
        let wrongCertificate = try profile("org.ipawatch.unrelated", cert: Data([0]))
        XCTAssertNil(try WidgetSigningPlan.selectPrimary(bundleID: app.bundleID, preferred: original, saved: [], certificate: cert, now: date))
        XCTAssertEqual(try WidgetSigningPlan.ordinarySignerInput(bundleID: app.bundleID, preferred: original, saved: [], certificate: cert, now: date)?.path, original.path)
        XCTAssertEqual(try WidgetSigningPlan.ordinarySignerInput(bundleID: app.bundleID, preferred: original, saved: [exact], certificate: cert, now: date)?.path, exact.path)
        XCTAssertNil(try WidgetSigningPlan.ordinarySignerInput(bundleID: app.bundleID, preferred: expired, saved: [], certificate: cert, now: date))
        XCTAssertNil(try WidgetSigningPlan.ordinarySignerInput(bundleID: app.bundleID, preferred: wrongCertificate, saved: [], certificate: cert, now: date))
    }

    func testUnauthorizedGroupAndUnrecognizedLayoutAreDenied() throws {
        XCTAssertThrowsError(try select([profile(widget.bundleID, ["group.other"])]))
        let irregular = WidgetSigningPlan.Target(path: "Other/Fixture.appex", bundleID: widget.bundleID, originalEntitlements: [:])
        XCTAssertThrowsError(try select([profile(widget.bundleID)], widget: irregular))
    }
}
#endif
