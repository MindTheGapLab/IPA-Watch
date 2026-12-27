import SwiftUI

// One short, distinct gesture per tab. No timer or animation runs while idle.
enum WatchTabMotion: CaseIterable {
    case home, updates, add, settings

    var pose: Pose {
        switch self {
        case .home: return Pose(scale: 1.16, y: -4, degrees: 0)
        case .updates: return Pose(scale: 0.96, y: 4, degrees: 0)
        case .add: return Pose(scale: 1.12, y: -1, degrees: 78)
        case .settings: return Pose(scale: 1.05, y: 0, degrees: 42)
        }
    }

    struct Pose: Equatable {
        let scale: CGFloat
        let y: CGFloat
        let degrees: Double
        static let resting = Pose(scale: 1, y: 0, degrees: 0)
    }

    func pose(active: Bool, reduceMotion: Bool) -> Pose {
        active && !reduceMotion ? pose : .resting
    }
}

// The animation is scoped to the glyph; the selected page, badge, label,
// hit target and surrounding navigation layout are never animated by this view.
struct WatchTabMicroMotion<Content: View>: View {
    let motion: WatchTabMotion
    let event: Int?
    @ViewBuilder let content: () -> Content
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var active = false

    private struct Request: Equatable {
        let event: Int?
        let reduceMotion: Bool
    }

    var body: some View {
        let pose = motion.pose(active: active, reduceMotion: reduceMotion)
        content()
            .scaleEffect(pose.scale)
            .rotationEffect(.degrees(pose.degrees))
            .offset(y: pose.y)
            .task(id: Request(event: event, reduceMotion: reduceMotion)) {
                // A new tap or selection cancels the preceding task.
                var transaction = Transaction()
                transaction.disablesAnimations = true
                withTransaction(transaction) { active = false }
                guard event != nil, !reduceMotion, !Task.isCancelled else { return }
                // Separate the reset from the new animation for rapid repeat taps.
                await Task.yield()
                guard !Task.isCancelled else { return }
                withAnimation(.easeOut(duration: 0.15)) { active = true }
                do {
                    try await Task.sleep(nanoseconds: 155_000_000)
                } catch { return }
                guard !Task.isCancelled else { return }
                withAnimation(.spring(response: 0.25, dampingFraction: 0.66)) {
                    active = false
                }
            }
    }
}
