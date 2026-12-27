import Foundation
import XCTest
@testable import IPAWatch

final class MixedPlatformReleaseTests: XCTestCase {
    @MainActor
    private func client() -> ReleaseClient {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [MixedPlatformFixture.self]
        return ReleaseClient(session: URLSession(configuration: config))
    }

    @MainActor
    func testMinisBetaSkipsAndroidAndPreservesVariant() async throws {
        let stale = Release(tag: "0-beta-build51",
                            url: URL(string: "https://github.com/OpenMinis/OpenMinis/releases/tag/0-beta-build51")!,
                            assets: [], checked: Date(), etag: "old", channel: .beta)
        var app = TrackedApp(repo: "OpenMinis/OpenMinis", installed: "1.17 (30)", latest: stale, channel: .beta)
        XCTAssertNil(app.release)
        let result = await client().check(app.repo, cached: stale, feed: nil, channel: .beta)
        let release = try XCTUnwrap(result.release)
        XCTAssertEqual(release.tag, "ios-v1.17-beta-build30")
        XCTAssertEqual(release.versionLabel, "1.17")
        XCTAssertEqual(release.build, "30")
        XCTAssertEqual(release.assets.count, 5)
        XCTAssertEqual(app.selectedPackage(release)?.name, "Minis-1.17-30-basic-jit.ipa")
        app.preferredIPAName = "Minis-1.17-16-full-jit.ipa"
        XCTAssertEqual(app.selectedPackage(release)?.name, "Minis-1.17-30-full-jit.ipa")
        app.preferredIPAName = "unknown.ipa"
        XCTAssertNil(app.selectedPackage(release))
        XCTAssertEqual(app.releaseVersions(release).base?.version, "1.17")
        XCTAssertEqual(app.releaseVersions(release).base?.build, "30")
        XCTAssertNil(release.verifiedPackage)
    }

    @MainActor
    func testMinisMissingStableDoesNotPickAndroidOrBeta() async {
        let result = await client().check("openminis/openminis", cached: nil, feed: nil, channel: .stable)
        XCTAssertNil(result.release)
        XCTAssertNil(result.feed)
        XCTAssertEqual(result.warning, .missing)
        XCTAssertTrue(ReleaseChannel.stable.matches("ios-v1.18-build31", prerelease: false, repo: "openminis/openminis"))
    }

    @MainActor
    func testAssetPlatformTakesPrecedenceAndTagOnlyTrackersStillWork() async throws {
        let mixed = client()
        let phone = await mixed.check("fixture/mixed", cached: nil, feed: nil, channel: .stable)
        let phoneRelease = try XCTUnwrap(phone.release)
        XCTAssertEqual(phoneRelease.tag, "2.0")
        XCTAssertEqual(phoneRelease.assets.map(\.name), ["App-ios.ipa"])
        let tv = await mixed.check("fixture/mixed", cached: nil, feed: nil, channel: .stable, platform: .tvOS)
        XCTAssertEqual(tv.release?.tag, "tvos-v3.0")
        XCTAssertEqual(tv.release?.assets.map(\.name), ["App.ipa"])
        let generic = await mixed.check("fixture/tag-only", cached: nil, feed: nil, channel: .stable)
        XCTAssertEqual(generic.release?.tag, "v1.0")
        XCTAssertTrue(generic.release?.assets.isEmpty == true)
    }
}

private final class MixedPlatformFixture: URLProtocol {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}
    override func startLoading() {
        guard let url = request.url, url.host == "api.github.com" else {
            client?.urlProtocol(self, didFailWithError: URLError(.resourceUnavailable)); return
        }
        let repo = url.pathComponents.dropFirst(2).prefix(2).joined(separator: "/")
        func release(_ tag: String, _ title: String, _ beta: Bool, _ names: [String]) -> [String: Any] {
            let base = "https://github.com/\(repo)/releases"
            return ["tag_name": tag, "html_url": "\(base)/tag/\(tag)", "name": title,
                    "draft": false, "prerelease": beta, "assets": names.map { ["name": $0, "browser_download_url": "\(base)/download/\(tag)/\($0)"] }]
        }
        let entries: [[String: Any]]
        switch repo {
        case "openminis/openminis":
            // Public release metadata, no downloaded or embedded package binaries.
            entries = [
                release("0-beta-build51", "Android 1.17-beta.2 (build 51)", true, ["MinisApp-1.17-beta.2-build51-arm64-v8a.apk"]),
                release("1.16", "Android 1.16", false, ["MinisApp-1.16-arm64-v8a.apk"]),
                release("ios-v1.17-beta-build30", "iOS 1.17 beta (build 30)", true,
                        ["Minis-1.17-30-basic-jit.ipa", "Minis-1.17-30-group-jit.ipa", "Minis-1.17-30-full-jit.ipa",
                         "Minis-1.17-30-trollstore-jit.ipa", "Minis-1.17-30-trollstore-autojit-A11-or-older-ONLY.ipa"]),
                release("ios-v1.17-beta-build16", "iOS 1.17 beta (build 16)", true, ["Minis-1.17-16-full-jit.ipa"])
            ]
        case "fixture/mixed":
            entries = [release("tvos-v3.0", "Apple TV", false, ["App.ipa"]),
                       release("v2.9", "Android", false, ["App.apk"]),
                       release("2.0", "Multi-platform", false, ["App-ios.ipa", "App-tvos.ipa", "App.apk"])]
        default: entries = [release("v1.0", "Release 1.0", false, [])]
        }
        let data = try! JSONSerialization.data(withJSONObject: entries)
        let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: data)
        client?.urlProtocolDidFinishLoading(self)
    }
}
