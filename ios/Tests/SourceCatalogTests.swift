import XCTest
@testable import IPAWatch

final class SourceCatalogTests: XCTestCase {
    func testLegacyTubeHausGenericGitHubNameIsPresentationOnly() throws {
        let url = try XCTUnwrap(URL(string: "https://github.com/biolend83/tubehaus/releases/download/app-v2.7.0/TubeHaus-2.7.0-ipad.ipa"))
        let app = TrackedApp(repo: "", installed: "", latest: nil, key: "legacy-tubehaus",
                             provider: .source, name: "github.com", bundleId: "io.github.biolend83.tubehaus",
                             sourceURL: url, catalogID: url.absoluteString, catalogLabel: "github.com")
        XCTAssertEqual(app.displayName, "TubeHaus")
        XCTAssertEqual(app.catalogTitle, "TubeHaus")
        XCTAssertEqual(app.catalogVariant, sourceVariant("io.github.biolend83.tubehaus", "github.com"))
        XCTAssertEqual(app.id, "legacy-tubehaus")
        XCTAssertEqual(app.sourceURL, url)
        var customized = app
        customized.name = "My TubeHaus"
        XCTAssertEqual(customized.displayName, "My TubeHaus")
        customized.bundleId = "com.example.other"
        customized.name = "github.com"
        XCTAssertEqual(customized.displayName, "github.com")
    }

    func testSelectedRYPOEmulatorsKeepDistinctCatalogIdentities() throws {
        let url = try XCTUnwrap(URL(string: "https://raw.githubusercontent.com/Sami-Wali/ryP0-repository/main/repo.json"))
        let data = Data(#"{"name": "ryP0 test selection", "apps": [{"name": "Ymir-iOS", "bundleIdentifier": "io.github.jmillz269.ymir", "versions": [{"version": "v0.4.3", "downloadURL": "https://github.com/JMillz269/Ymir-iOS/releases/download/v0.4.3/ymir-ios-arm64-3fefa614.ipa"}]}, {"name": "DolphiniOS (nightly)", "bundleIdentifier": "me.oatmealDome.DolphiniOS", "versions": [{"version": "5.0.0b6", "downloadURL": "https://github.com/Sami-Wali/ryP0-repository/releases/download/nightly/dolphinios.ipa"}]}, {"name": "ARMSX2 (Stable)", "bundleIdentifier": "com.armsx2.stable", "versions": [{"version": "iOSv2.6.1", "downloadURL": "https://github.com/Sami-Wali/ryP0-repository/releases/download/nightly-2/armsx2-stable-iOSv2.6.1-bc656ab8376e.ipa"}]}]}"#.utf8)
        let entries = try sourceApps(data, url: url)
        XCTAssertEqual(entries.count, 3)
        let expected: [String] = [sourceVariant("io.github.jmillz269.ymir", "Ymir-iOS"), sourceVariant("me.oatmealDome.DolphiniOS", "DolphiniOS (nightly)"), sourceVariant("com.armsx2.stable", "ARMSX2 (Stable)")]
        XCTAssertEqual(Set(entries.compactMap(\.catalogVariant)), Set(expected))
    }

    func testSourcePickerDeduplicatesCurrentSourceWithoutHidingVariants() throws {
        let url = try XCTUnwrap(URL(string: "https://example.org/"))
        let sameURL = try XCTUnwrap(URL(string: "https://EXAMPLE.org:443#duplicate"))
        let differentURL = try XCTUnwrap(URL(string: "https://example.org/?channel=beta"))
        let current = TrackedApp(repo: "", installed: "458.0.0", latest: nil,
                                 provider: .source, name: "RyukGram", bundleId: "com.burbn.instagram", sourceURL: url)
        func candidate(_ url: URL, _ name: String = "RyukGram", reliable: Bool = false) -> DiscoveryCandidate {
            DiscoveryCandidate(kind: .source, url: url, name: name, developer: "Ryuk", iconURL: nil, release: nil,
                               reliable: reliable, bundleID: "com.burbn.instagram")
        }
        let rows = sourcePickerRows([candidate(url), candidate(sameURL, reliable: true),
                                    candidate(url, "RyukGram Beta"), candidate(differentURL)])
        XCTAssertEqual(rows.count, 3)
        let first = try XCTUnwrap(rows.first)
        XCTAssertTrue(first.reliable)
        XCTAssertEqual(rows.filter { $0.isCurrentSource(for: current) }.count, 1)
    }

    func testAppSearchDeduplicatesSharedPackageWithoutMergingVariants() throws {
        let repo = try XCTUnwrap(URL(string: "https://github.com/example/tubehaus"))
        let feed = try XCTUnwrap(URL(string: "https://example.com/altstore.json"))
        let ipa = repo.appendingPathComponent("releases/download/v1/TubeHaus.ipa")
        let release = Release(tag: "1", url: repo, assets: [.init(name: "TubeHaus.ipa", url: ipa)])
        let catalog = DiscoveryCandidate(kind: .source, url: feed, name: "TubeHaus", developer: nil,
                                         iconURL: nil, release: release, bundleID: "com.example.tubehaus")
        let github = DiscoveryCandidate(kind: .github, url: repo, name: "TubeHaus", developer: nil,
                                        iconURL: nil, release: release, bundleID: "com.example.tubehaus")
        let modified = DiscoveryCandidate(kind: .source, url: feed, name: "TubeHaus Plus", developer: nil,
                                          iconURL: nil, release: release, bundleID: "com.example.tubehaus")
        let unidentified = DiscoveryCandidate(kind: .github, url: repo, name: "TubeHaus", developer: nil,
                                              iconURL: nil, release: release)
        XCTAssertEqual(deduplicateAppSearch([catalog, github, modified]).map(\.name), ["TubeHaus", "TubeHaus Plus"])
        XCTAssertEqual(deduplicateAppSearch([catalog, github]).first?.url, repo)
        XCTAssertEqual(deduplicateAppSearch([catalog, unidentified]).count, 2)
    }

    @MainActor
    func testRejectedWallpapersLinkPersistsAndVerifiedReplacementKeepsInstalledVersion() async throws {
        let defaults = try XCTUnwrap(UserDefaults(suiteName: "IPAWatch.SourceTests." + UUID().uuidString))
        defaults.set(false, forKey: "ipa-watch-periodic")
        let originalURL = try XCTUnwrap(URL(string: "https://example.com/repo.lite.json"))
        let altURL = try XCTUnwrap(URL(string: "https://example.com/repo.lite.altstore.json"))
        let bundle = "com.ispazio.Wallpapers-Central"
        let app = TrackedApp(repo: "", installed: "2.8.4", latest: nil, key: "wallpapers-tracked",
                             provider: .source, name: "Wallpapers", bundleId: bundle, sourceURL: originalURL,
                             installedBuild: "7", monitorUpdates: true, trackedExplicit: true)
        defaults.set(try JSONEncoder().encode([app]), forKey: "ipa-watch-v1")
        let data = try catalogData(name: "Fixture", apps: [
            ["name": "Wallpapers", "bundleIdentifier": bundle,
             "versions": [["version": "2.8.5", "downloadURL": "https://example.com/Wallpapers.ipa"]]]
        ])
        let entries = try sourceApps(data, url: altURL)
        let entry = try XCTUnwrap(entries.first)
        let candidate = DiscoveryCandidate(kind: .source, url: altURL, name: entry.displayName, developer: nil,
                                           iconURL: nil, release: entry.latest, entry: entry,
                                           reliable: true, bundleID: bundle)
        let store = WatchStore(defaults: defaults)
        let rejected = await store.verifyAndReplaceUpdateSource(candidate, for: app.id, load: { _ in entries },
            verify: { asset in
                VerifiedPackage(bundleID: "com.example.wrong", version: "2.8.5", build: "8", assetURL: asset.url)
            })
        XCTAssertFalse(rejected)
        let restored = WatchStore(defaults: defaults)
        XCTAssertEqual(restored.sourceLinkRejection(candidate, for: app.id), "ipa-package-mismatch")
        XCTAssertEqual(restored.apps.first?.sourceURL, originalURL)
        let accepted = await restored.verifyAndReplaceUpdateSource(candidate, for: app.id,
            load: { url in XCTAssertEqual(url, altURL); return entries },
            verify: { asset in
                VerifiedPackage(bundleID: bundle, version: "2.8.5", build: "8", assetURL: asset.url)
            })
        XCTAssertTrue(accepted)
        let reopened = WatchStore(defaults: defaults)
        XCTAssertEqual(reopened.apps.first?.id, app.id)
        XCTAssertEqual(reopened.apps.first?.sourceURL, altURL)
        XCTAssertEqual(reopened.apps.first?.installed, "2.8.4")
        XCTAssertEqual(reopened.apps.first?.installedBuild, "7")
        XCTAssertNil(reopened.sourceLinkRejection(candidate, for: app.id))
    }

    func testNameOnlyCatalogSearchInArabicAndEnglish() throws {
        let url = try XCTUnwrap(URL(string: "https://example.com/apps.json"))
        let data = try catalogData(name: "Fixture", apps: [
            entry(name: "TubeHaus", bundle: "com.example.tubehaus"),
            entry(name: "استوديو الصور", bundle: "com.example.photos")
        ])
        let apps = try sourceApps(data, url: url)
        XCTAssertEqual(matchingCatalogApps(apps, query: "TubeHaus").map(\.displayName), ["TubeHaus"])
        XCTAssertEqual(matchingCatalogApps(apps, query: "استوديو الصور").map(\.displayName), ["استوديو الصور"])
        XCTAssertTrue(matchingCatalogApps(apps, query: "Unknown fixture").isEmpty)
    }

    private func catalogData(name: String, apps: [[String: Any]]) throws -> Data {
        try JSONSerialization.data(withJSONObject: ["name": name, "apps": apps])
    }

    private func entry(name: String, bundle: String) -> [String: Any] {
        ["name": name, "bundleIdentifier": bundle,
         "versions": [["version": "1.0", "downloadURL": "https://example.com/\(bundle).ipa"]]]
    }

    func testCatalogPreviewCountsProgramsWithoutTrackingThem() throws {
        let data = try catalogData(name: "Alan's Gigantic Repo",
                                   apps: [entry(name: "Alpha", bundle: "com.example.alpha"),
                                          entry(name: "Beta", bundle: "com.example.beta")])
        let apps = try sourceApps(data, url: URL(string: "https://fastsign.dev/repo.json"))
        XCTAssertEqual(apps.count, 2)
        XCTAssertEqual(apps.first?.catalogTitle, "Alan's Gigantic Repo")
        XCTAssertEqual(apps.first?.catalogGroup, "https://fastsign.dev/repo.json")
        // A saved catalog contributes source entries only, never tracked app cards.
        XCTAssertFalse(apps.contains(where: \.inMyApps))
    }

    func testMatchingCatalogEntriesNeverCrossSourcesOrVariants() throws {
        let firstURL = try XCTUnwrap(URL(string: "https://example.com/source-a.json"))
        let secondURL = try XCTUnwrap(URL(string: "https://example.com/source-b.json"))
        let data = try catalogData(name: "Test", apps: [
            entry(name: "Alpha", bundle: "com.example.alpha"),
            entry(name: "Alpha Modified", bundle: "com.example.alpha")
        ])
        let first = try sourceApps(data, url: firstURL)
        let second = try sourceApps(data, url: secondURL)
        XCTAssertEqual(first.count, 2)
        XCTAssertEqual(second.count, 2)
        XCTAssertTrue(first[0].isSameCatalogEntry(as: first[0]))
        XCTAssertFalse(first[0].isSameCatalogEntry(as: first[1]))
        XCTAssertFalse(first[0].isSameCatalogEntry(as: second[0]))
        XCTAssertTrue(first[0].sameTrackedRecord(as: second[0]))
        XCTAssertFalse((first + second).contains(where: \.inMyApps))
    }

    func testWallpapersCatalogMatchKeepsFeedIdentityAndRejectsOtherVariants() throws {
        let bundle = "com.ispazio.Wallpapers-Central"
        let lite = try XCTUnwrap(URL(string: "https://example.com/repo.lite.json"))
        let alt = try XCTUnwrap(URL(string: "https://example.com/repo.lite.altstore.json"))
        let data = try catalogData(name: "Alan's Gigantic Repo", apps: [
            ["name": "Wallpapers Central", "bundleIdentifier": bundle, "developerName": "Publisher",
             "versions": [["version": "2.8.5", "downloadURL": "https://example.com/Wallpapers.ipa"]]],
            ["name": "Wallpapers Central Plus", "bundleIdentifier": bundle, "developerName": "Publisher",
             "versions": [["version": "2.8.5", "downloadURL": "https://example.com/Plus.ipa"]]]
        ])
        let entries = try sourceApps(data, url: lite) + sourceApps(data, url: alt)
        var tracked = TrackedApp(repo: "", installed: "2.8", latest: nil, provider: .source,
                                 name: "Wallpapers-Central", bundleId: bundle.lowercased(),
                                 developerName: "Publisher")
        let matches = matchingCatalogReleases(entries, for: tracked)
        XCTAssertEqual(matches.count, 2)
        XCTAssertEqual(Set(matches.compactMap(\.sourceURL)), [lite, alt])
        XCTAssertTrue(matches.allSatisfy { $0.latest?.tag == "2.8.5" })
        tracked.developerName = "Different publisher"
        XCTAssertTrue(matchingCatalogReleases(entries, for: tracked).isEmpty)
        tracked.developerName = "Publisher"
        tracked.name = "Wallpapers"
        XCTAssertTrue(matchingCatalogReleases(entries, for: tracked).isEmpty)
    }

    @MainActor
    func testRejectedWallpapersSourcePersistsWithoutOverwritingInstalledRecord() async throws {
        let defaults = try XCTUnwrap(UserDefaults(suiteName: "ipawatch.reject." + UUID().uuidString))
        let lite = URL(string: "https://example.org/repo.lite.json")!
        let alt = URL(string: "https://example.org/repo.lite.altstore.json")!
        let bundle = "com.ispazio.Wallpapers-Central"
        let original = TrackedApp(repo: "", installed: "2.8.4", latest: nil, key: "wallpapers",
                                  provider: .source, name: "Wallpapers", bundleId: bundle,
                                  developerName: "Fixture Publisher", sourceURL: lite, trackedExplicit: true)
        defaults.set(try JSONEncoder().encode([original]), forKey: "ipa-watch-v1")
        let data = try catalogData(name: "Fixture Repo", apps: [[
            "name": "Wallpapers", "bundleIdentifier": bundle, "developerName": "Fixture Publisher",
            "versions": [["version": "2.8.5", "downloadURL": "https://example.org/releases/Wallpapers.ipa"]]
        ]])
        let catalog = try XCTUnwrap(sourceApps(data, url: alt).first)
        let candidate = DiscoveryCandidate(kind: .source, url: alt, name: "Wallpapers", developer: "Fixture Publisher",
                                           iconURL: nil, release: catalog.latest, entry: catalog, reliable: true, bundleID: bundle)
        let store = WatchStore(defaults: defaults)
        let accepted = await store.verifyAndReplaceUpdateSource(candidate, for: original.id, load: { url in
            XCTAssertEqual(url, alt)
            return try sourceApps(data, url: url)
        }, verify: { asset in
            XCTAssertEqual(asset.url.path, "/releases/Wallpapers.ipa")
            return VerifiedPackage(bundleID: "wrong.fixture.app", version: "2.8.5", build: "1", assetURL: asset.url)
        })
        XCTAssertFalse(accepted)
        let reopened = WatchStore(defaults: defaults)
        XCTAssertEqual(reopened.sourceLinkRejection(candidate, for: original.id), "ipa-package-mismatch")
        XCTAssertEqual(reopened.apps.first?.sourceURL, lite)
        XCTAssertEqual(reopened.apps.first?.installed, "2.8.4")
        XCTAssertTrue(verifiedAlternatives([candidate], to: original, rejecting: [alt]).isEmpty)
        XCTAssertEqual(verifiedAlternatives([candidate], to: original, rejecting: []).first?.reliable, false)
    }

    func testCatalogFileUsesTheFileNameAsItsIdentity() throws {
        let data = try catalogData(name: "Local Repo", apps: [entry(name: "Alpha", bundle: "com.example.alpha")])
        let apps = try sourceApps(data, filename: "My Repo.json")
        XCTAssertEqual(apps.first?.catalogID, "file:my repo.json")
        XCTAssertEqual(apps.first?.catalogTitle, "Local Repo")
    }

    func testCatalogErrorsAreDistinctForSizeAndFormat() throws {
        let oversized = Data(repeating: 0x20, count: SourceCatalogLimits.bytes + 1)
        XCTAssertThrowsError(try sourceApps(oversized)) { error in
            guard case ImportError.sourceTooLarge = error else {
                return XCTFail("Expected sourceTooLarge, got \(error)")
            }
        }
        XCTAssertThrowsError(try sourceApps(Data("{".utf8))) { error in
            guard case ImportError.sourceFormat = error else {
                return XCTFail("Expected sourceFormat, got \(error)")
            }
        }
        XCTAssertThrowsError(try sourceApps(Data("{\"apps\":{}}".utf8))) { error in
            guard case ImportError.sourceFormat = error else {
                return XCTFail("Expected sourceFormat, got \(error)")
            }
        }
        let many = (0...SourceCatalogLimits.uniqueApps).map { entry(name: "App \($0)", bundle: "com.example.app\($0)") }
        XCTAssertThrowsError(try sourceApps(try catalogData(name: "Too Many", apps: many))) { error in
            guard case ImportError.sourceTooLarge = error else {
                return XCTFail("Expected sourceTooLarge, got \(error)")
            }
        }
    }

    func testCatalogCountsUniqueAppsAfterDeduplicationAndBoundsRawEntries() throws {
        let catalog = (0..<833).map { entry(name: "App \($0)", bundle: "com.example.app\($0)") }
        let repeated = (0..<11_075).map { catalog[$0 % catalog.count] }
        XCTAssertEqual(try sourceApps(catalogData(name: "Large catalog", apps: repeated)).count, 833)
        let tooManyRecords = Array(repeating: catalog[0], count: SourceCatalogLimits.rawEntries + 1)
        XCTAssertThrowsError(try sourceApps(catalogData(name: "Oversized catalog", apps: tooManyRecords))) { error in
            guard case ImportError.sourceTooLarge = error else {
                return XCTFail("Expected sourceTooLarge, got \(error)")
            }
        }
    }

    func testNotificationVersionRequiresVerificationAndIsRecordedOnce() {
        let asset = Release.Asset(name: "App.ipa", url: URL(string: "https://example.com/App.ipa")!)
        let page = URL(string: "https://github.com/owner/repo")!
        let unverified = Release(tag: "2.0", url: page, assets: [asset])
        let unverifiedApp = TrackedApp(repo: "owner/repo", installed: "1.0", latest: unverified, channel: .stable)
        XCTAssertNil(unverifiedApp.markableVersion)

        let verified = VerifiedPackage(bundleID: "com.example.app", version: "2.0", build: "2",
                                       assetURL: asset.url)
        let release = Release(tag: "2.0", url: page, assets: [asset], verifiedPackage: verified)
        var app = TrackedApp(repo: "owner/repo", installed: "1.0", latest: release, channel: .stable)
        XCTAssertEqual(app.markableVersion, "2.0")

        app.recordNotification(for: "2.0")
        XCTAssertTrue(app.wasNotified(about: "2.0"))
        XCTAssertTrue(app.wasNotified(about: "2.0.0"))
        XCTAssertFalse(app.wasNotified(about: "3.0"))
        app.recordNotification(for: "2.0")
        XCTAssertEqual(app.notifiedReleases, ["2.0"])
    }

    func testSourceMissingRecordStaysInMyApps() {
        let app = TrackedApp(repo: "", installed: "1.0", latest: nil, provider: .ipa,
                             name: "Car App", bundleId: "com.example.car", sourceMissing: true)
        XCTAssertTrue(app.inMyApps)
        XCTAssertFalse(app.monitorsUpdates)
    }

    func testTrackedRecordIdentityMatchesBundleVariant() {
        let a = TrackedApp(repo: "", installed: "1.0", latest: nil, provider: .source,
                           name: "App", bundleId: "com.example.app")
        let b = TrackedApp(repo: "", installed: "2.0", latest: nil, provider: .ipa,
                           name: "App Renamed", bundleId: "com.example.app")
        let c = TrackedApp(repo: "", installed: "1.0", latest: nil, provider: .source,
                           name: "App", bundleId: "com.example.app.other")
        XCTAssertTrue(a.sameTrackedRecord(as: b))
        XCTAssertFalse(a.sameTrackedRecord(as: c))
        XCTAssertTrue(a.isDistinctVariant(from: c))
    }

    func testIsAppIPAFiltersTvOSAndTestBundles() {
        XCTAssertTrue(isAppIPA("TubeHaus-2.7.0-ipad.ipa"))
        XCTAssertFalse(isAppIPA("TubeHaus-2.7.0-appletv.ipa"))
        XCTAssertFalse(isAppIPA("iCTRL-UITests.ipa"))
        XCTAssertFalse(isAppIPA("AppTests.ipa"))
    }

    func testBulkSourcesDeduplicateAndRejectNonPublicLines() {
        let input = [
            "https://a.example/repo.json",
            "not a url",
            "https://a.example/repo.json",
            "http://insecure.example/repo.json",
            " https://c.example/repo.json "
        ].joined(separator: "\n")
        XCTAssertEqual(bulkSourceURLs(input).map(\.absoluteString),
                       ["https://a.example/repo.json", "https://c.example/repo.json"])
        XCTAssertTrue(bulkSourceURLs("").isEmpty)
    }

    /// A website that publishes only a version must never be treated as if that
    /// version were also the build number.
    func testSysMetricMeasurementNeverGuessesABuild() throws {
        let url = try XCTUnwrap(URL(string: "https://sysmetricmeasurement.example/"))
        let app = TrackedApp(repo: "", installed: "1.4.2", latest: nil, provider: .website,
                             name: "SysMetricMeasurement",
                             bundleId: "com.example.sysmetricmeasurement")
        let release = Release(tag: "1.4.2", url: url, assets: [], source: "website")
        XCTAssertNil(VersionParts("1.4.2")?.build)
        XCTAssertNil(release.build)
        XCTAssertEqual(app.comparison(with: release), .buildUnverified)
    }

    /// Zeus is only accepted through its official catalog identity. A catalog
    /// entry with a different bundle ID stays a separate, untrusted variant.
    func testZeusRequiresThePublishedCatalogIdentity() throws {
        let app = TrackedApp(repo: "", installed: "", latest: nil, provider: .source,
                             name: "Zeus", bundleId: "app.reiko.zeus",
                             sourceURL: try XCTUnwrap(URL(string: "https://repo.getzeus.app/")))
        XCTAssertTrue(matchesDiscoveryIdentity(app, bundle: "app.reiko.zeus", name: "Zeus"))
        XCTAssertFalse(matchesDiscoveryIdentity(app, bundle: "co.spookysoft.zeus", name: "Zeus"))
        let catalog = try XCTUnwrap(URL(string: "https://repo.getzeus.app/"))
        let ipa = try XCTUnwrap(URL(string: "https://repo.getzeus.app/Zeus.ipa"))
        let verified = DiscoveryCandidate(kind: .source, url: catalog, name: "Zeus", developer: nil,
                                          iconURL: nil, release: Release(tag: "1.0", url: ipa, assets: []),
                                          reliable: true, bundleID: "app.reiko.zeus")
        XCTAssertNotNil(verifiedAutomaticSource(app, candidates: [verified]))
        let impostor = DiscoveryCandidate(kind: .source,
                                          url: try XCTUnwrap(URL(string: "https://example.com/Zeus.json")),
                                          name: "Zeus", developer: nil, iconURL: nil,
                                          release: Release(tag: "1.0", url: ipa, assets: []),
                                          reliable: true, bundleID: "co.spookysoft.zeus")
        XCTAssertNil(verifiedAutomaticSource(app, candidates: [impostor]))
    }

    func testMovieBoxProCatalogStaysAvailableUntilTracked() throws {
        let url = try XCTUnwrap(URL(string: "https://example.com/moviebox.json"))
        let data = Data(#"{"name":"MovieBoxPro","apps":[{"name":"MovieBoxPro","bundleIdentifier":"com.xd.mbp31","versions":[{"version":"1.0","downloadURL":"https://example.com/MovieBoxPro.ipa"}]}]}"#.utf8)
        let entries = try sourceApps(data, url: url)
        XCTAssertEqual(entries.count, 1)
        XCTAssertEqual(entries.first?.provider, .source)
        XCTAssertEqual(entries.first?.catalogID, url.absoluteString)
        XCTAssertFalse(entries.first?.inMyApps == true)
    }
}

extension SourceCatalogTests {
    func testTVOSCatalogSameBundleAndNameRemainSeparate() throws {
        // Stremio uses com.stremio.pal on both platforms.
        let data = Data("""
        {"name":"Mixed catalog","apps":[{"name":"Stremio","bundleIdentifier":"com.stremio.pal",
        "versions":[{"version":"2.2.0","downloadURL":"https://dl.strem.io/apple/2.2.0b30/ios/stremio_iOS.ipa"},
        {"version":"2.1.4","buildVersion":"29","downloadURL":"https://dl.strem.io/apple/2.1.4b29/tvos/stremio_tvOS.ipa"}]}]}
        """.utf8)
        let entries = try sourceApps(data, url: URL(string: "https://example.com/mixed.json"))
        XCTAssertEqual(entries.count, 2)
        let ios = try XCTUnwrap(entries.first { !$0.isTVOS })
        let tv = try XCTUnwrap(entries.first(where: \.isTVOS))
        XCTAssertEqual(ios.latest?.tag, "2.2.0")
        XCTAssertEqual(tv.latest?.tag, "2.1.4")
        XCTAssertEqual(tv.latest?.build, "29")
        XCTAssertNotEqual(ios.id, tv.id)
        XCTAssertFalse(ios.sameTrackedRecord(as: tv))
        XCTAssertTrue(ios.isDistinctVariant(from: tv))
        XCTAssertEqual(matchingCatalogReleases(entries, for: tv).map(\.id), [tv.id])
        XCTAssertEqual(matchingCatalogReleases(entries, for: ios).map(\.id), [ios.id])
        XCTAssertFalse(InventoryScanSelection.trackedBundleIDs([TrackedApp(repo: "", installed: "2.1.4",
            latest: tv.latest, name: "Stremio", bundleId: "com.stremio.pal", platform: .tvOS)]).contains("com.stremio.pal"))
    }

    func testTVOSNuvioAndVyseCatalogsPreserveExistingRecords() throws {
        let fixtures: [(String, String, String, String)] = [
            ("NuvioTVOS", "com.pyksel.nuviotvos", "3.6.0", "https://github.com/bobsupra/NuvioTVOS/releases/download/tvos-beta-3.6.0/NuvioTV-3.6.0-unsigned-release.ipa"),
            ("VyseTV tvOS", "com.vyse.vyseTv", "1.1.8", "https://example.com/VyseTV-tvOS.ipa"),
            ("Stremio", "com.stremio.pal", "2.1.4", "https://dl.strem.io/apple/2.1.4b29/tvos/stremio_tvOS.ipa")
        ]
        let sources = [
            "https://raw.githubusercontent.com/bobsupra/NuvioTVOS/main/apps.json",
            "https://updates.vysetv.cc/altstore.json",
            "https://gorlev.github.io/stremio-altstore/stremio-tvos.json"
        ]
        for ((name, bundle, version, address), source) in zip(fixtures, sources) {
            let url = try XCTUnwrap(URL(string: source))
            let data = try JSONSerialization.data(withJSONObject: ["apps": [
                ["name": name, "bundleIdentifier": bundle, "versions": [["version": version, "downloadURL": address]]]
            ]])
            let entry = try XCTUnwrap(sourceApps(data, url: url).first)
            // Existing 1.3.8 keys were source URL + bundle/name, with no platform suffix.
            let originalKey = "source:" + source + "|" + sourceVariant(bundle, name)
            let legacy = TrackedApp(repo: "", installed: version, latest: nil, key: originalKey,
                provider: .source, name: name, bundleId: bundle, sourceURL: url,
                catalogID: source)
            XCTAssertTrue(entry.isTVOS)
            XCTAssertEqual(entry.latest?.tag, version)
            XCTAssertTrue(legacy.isTVOS)
            XCTAssertEqual(legacy.id, originalKey)
            XCTAssertTrue(legacy.isSameCatalogEntry(as: entry))
            XCTAssertEqual(matchingCatalogReleases([entry], for: legacy).map(\.id), [entry.id])
        }
    }

    func testTwitchUnblockTVCatalogAndLegacyRecordAreClassifiedAsTVOS() throws {
        let url = try XCTUnwrap(URL(string: "https://raw.githubusercontent.com/MXFia19/TwitchUnblock/master/apps-tv-stable.json"))
        let asset = try XCTUnwrap(URL(string: "https://github.com/MXFia19/TwitchUnblock/releases/download/tv-80/TwitchUnblockTV-0.1.80.ipa"))
        let data = Data(#"{"name":"TwitchUnblock TV","apps":[{"name":"TwitchUnblock TV","bundleIdentifier":"com.mxfia19.TwitchUnblockTV","versions":[{"version":"0.1.80","buildVersion":"80","downloadURL":"https://github.com/MXFia19/TwitchUnblock/releases/download/tv-80/TwitchUnblockTV-0.1.80.ipa"}]}]}"#.utf8)
        let entry = try XCTUnwrap(sourceApps(data, url: url).first)
        XCTAssertTrue(entry.isTVOS)
        XCTAssertEqual(entry.latest?.tag, "0.1.80")
        XCTAssertEqual(entry.latest?.build, "80")
        XCTAssertFalse(isAppIPA(asset.lastPathComponent))
        XCTAssertTrue(isPlatformIPA(asset.lastPathComponent, url: asset, platform: .tvOS))
        let legacy = TrackedApp(repo: "", installed: "0.1.80", latest: nil, key: "legacy-twitch-tv",
                                provider: .source, name: "TwitchUnblock TV", bundleId: "com.mxfia19.TwitchUnblockTV",
                                sourceURL: url, catalogID: url.absoluteString, platform: .iOS)
        XCTAssertTrue(legacy.isTVOS)
        XCTAssertEqual(legacy.id, "legacy-twitch-tv")
        XCTAssertTrue(legacy.isSameCatalogEntry(as: entry))
        XCTAssertTrue(AppPlatform.matches(VerifiedPackage(bundleID: "com.mxfia19.TwitchUnblockTV", version: "0.1.80", build: "80", assetURL: asset, platform: .tvOS), expected: .tvOS))
        XCTAssertFalse(TrackedApp(repo: "mxfia19/twitchunblock", installed: "", latest: nil,
                                  name: "TwitchUnblock", bundleId: "com.mxfia19.TwitchUnblock").isTVOS)
    }

    func testTubeHausTVDisplaysPublisherNameAndIcon() throws {
        let app = TrackedApp(repo: "biolend83/tubehaus", installed: "3.0.1", latest: nil,
                             name: "tubehaus", bundleId: "io.github.biolend83.tubehaus.tv", platform: .tvOS)
        XCTAssertEqual(app.displayName, "TubeHaus")
        XCTAssertNotNil(app.displayIconURL)
        XCTAssertTrue(app.isTVOS)
    }

    func testTVOSPackagePlatformMustBeVerifiedBeforeComparingVersions() throws {
        XCTAssertEqual(AppPlatform.plist(["CFBundleSupportedPlatforms":["AppleTVOS"]]), .tvOS)
        XCTAssertEqual(AppPlatform.plist(["DTPlatformName":"appletvos"]), .tvOS)
        XCTAssertEqual(AppPlatform.plist(["CFBundleSupportedPlatforms":["iPhoneOS"]]), .iOS)
        XCTAssertNil(AppPlatform.plist([:]))
        let url = URL(string: "https://example.com/stremio-tvOS.ipa")!
        var release = Release(tag: "2.1.4", url: url, assets: [.init(name: "stremio-tvOS.ipa", url: url)], build: "29")
        var app = TrackedApp(repo: "", installed: "2.1.4", latest: release,
            provider: .source, name: "Stremio", bundleId: "com.stremio.pal", installedBuild: "28", platform: .tvOS)
        XCTAssertFalse(app.hasUpdate)
        XCTAssertEqual(app.comparison(with: release), .unknown)
        release.verifiedPackage = VerifiedPackage(bundleID: "com.stremio.pal", version: "2.1.4", build: "29", assetURL: url, platform: .iOS)
        app.latest = release
        XCTAssertFalse(app.hasUpdate)
        XCTAssertEqual(app.comparison(with: release), .unknown)
        release.verifiedPackage?.platform = .tvOS
        app.latest = release
        XCTAssertTrue(app.hasUpdate)
        XCTAssertEqual(app.comparison(with: release), .update)
        app.installedBuild = "29"
        XCTAssertEqual(app.comparison(with: release), .current)
        #if IPA_WATCH_LOCAL_SIGNING
        XCTAssertNil(LocalSigningSource(app: app))
        #endif
    }

    func testTVOSMixedGitHubAssetsArePlatformSpecific() {
        let base = "https://github.com/biolend83/tubehaus/releases/download/app-v3.0.1/"
        func asset(_ file: String) -> Release.Asset { .init(name: file, url: URL(string: base + file)!) }
        let ios = asset("TubeHaus-3.0.1-ipad.ipa")
        let tv = asset("TubeHaus-3.0.1-AppleTV-beta.ipa")
        let tests = asset("TubeHaus-3.0.1-AppleTV-UITests.ipa")
        XCTAssertTrue(repositoryIPA(ios, repo: "biolend83/tubehaus", platform: .iOS))
        XCTAssertFalse(repositoryIPA(ios, repo: "biolend83/tubehaus", platform: .tvOS))
        XCTAssertFalse(repositoryIPA(tv, repo: "biolend83/tubehaus", platform: .iOS))
        XCTAssertTrue(repositoryIPA(tv, repo: "biolend83/tubehaus", platform: .tvOS))
        XCTAssertFalse(repositoryIPA(tests, repo: "biolend83/tubehaus", platform: .tvOS))
        XCTAssertFalse(TrackedApp(repo: "hubzzzgr/sidestore-tvos", installed: "", latest: nil).isTVOS)
    }
}
