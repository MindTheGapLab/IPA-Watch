import BackgroundTasks
import Foundation
import OSLog
import UIKit

/// An iOS 26 continuation for a check that the user starts in the app. The
/// persisted check queue remains the source of truth; the system task grants
/// runtime to the same operation, not to a second copy of the check.
@available(iOS 26.0, *)
@MainActor
final class ManualCheckContinuation {
    static let shared = ManualCheckContinuation()
    private let logger = Logger(subsystem: "org.ipawatch.app", category: "CheckAll")
    private var identifierPrefix = "org.ipawatch.app.check-all."

    // A signer may change the bundle ID. Only request the real bundle's
    // scheduler namespace if its installed Info.plist explicitly allows it.
    nonisolated static func permittedPrefix(bundleID: String?, allowedIDs: [String]) -> String? {
        guard let bundleID, !bundleID.isEmpty else { return nil }
        let prefix = bundleID + ".check-all."
        return allowedIDs.contains(prefix + "*") ? prefix : nil
    }

    private func identifier(_ id: UUID) -> String { identifierPrefix + id.uuidString }
    private var run: UUID?
    private var systemTask: BGContinuedProcessingTask?
    private var onExpiration: (() -> Void)?
    private var onStatus: ((String) -> Void)?
    private var status = (completed: 0, total: 1)

    private func register(_ id: UUID) -> Bool {
        BGTaskScheduler.shared.register(forTaskWithIdentifier: identifier(id), using: nil) { task in
            Task { @MainActor in
                guard let continued = task as? BGContinuedProcessingTask else {
                    task.setTaskCompleted(success: false)
                    return
                }
                self.accept(continued, id: id)
            }
        }
    }

    func begin(completed: Int, total: Int, statusChanged: @escaping (String) -> Void,
               expired: @escaping () -> Void) -> UUID? {
        guard run == nil, UIApplication.shared.applicationState != .background else {
            statusChanged("check-background-unavailable")
            return nil
        }
        let allowed = Bundle.main.object(forInfoDictionaryKey: "BGTaskSchedulerPermittedIdentifiers") as? [String] ?? []
        guard let prefix = Self.permittedPrefix(bundleID: Bundle.main.bundleIdentifier, allowedIDs: allowed) else {
            statusChanged("check-background-bundle-mismatch")
            return nil
        }
        identifierPrefix = prefix
        let id = UUID()
        guard register(id) else {
            logger.notice("Continued check registration failed")
            statusChanged("check-background-unavailable")
            return nil
        }
        run = id
        onExpiration = expired
        onStatus = statusChanged
        status = (completed, max(total, 1))
        let request = BGContinuedProcessingTaskRequest(identifier: identifier(id), title: "IPA Watch",
                                                       subtitle: WatchLanguage.text("checking"))
        // Keep the current check running in the foreground while iOS waits
        // for capacity, instead of silently giving up on system continuation.
        request.strategy = .queue
        do {
            try BGTaskScheduler.shared.submit(request)
            statusChanged("check-background-queued")
            return id
        } catch {
            logger.notice("Continued check submission failed with code \((error as NSError).code, privacy: .public)")
            run = nil
            onExpiration = nil
            onStatus = nil
            statusChanged("check-background-unavailable")
            return nil
        }
    }

    private func accept(_ task: BGContinuedProcessingTask, id: UUID) {
        guard run == id, systemTask == nil else {
            task.setTaskCompleted(success: false)
            return
        }
        systemTask = task
        onStatus?("check-background-running")
        task.expirationHandler = { [weak self] in
            Task { @MainActor in
                guard let self, self.run == id else { return }
                self.onExpiration?()
                self.finish(id, success: false)
            }
        }
        report(completed: status.completed, total: status.total)
    }

    // A queued scheduler request is still valid. Don't discard it when the
    // short UIKit grace period expires before the OS accepts the request.
    func isScheduled(_ id: UUID) -> Bool { run == id }

    func report(completed: Int, total: Int) {
        status = (completed, max(total, 1))
        systemTask?.progress.totalUnitCount = Int64(status.total)
        systemTask?.progress.completedUnitCount = Int64(min(completed, status.total))
    }

    func finish(_ id: UUID, success: Bool) {
        guard run == id else { return }
        run = nil
        onExpiration = nil
        onStatus = nil
        if let task = systemTask {
            systemTask = nil
            task.expirationHandler = nil
            task.setTaskCompleted(success: success)
        } else {
            BGTaskScheduler.shared.cancel(taskRequestWithIdentifier: identifier(id))
        }
    }
}
