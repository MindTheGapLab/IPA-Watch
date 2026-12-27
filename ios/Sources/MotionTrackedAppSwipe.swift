import SwiftUI

// Bounded directional geometry: gestures only reveal actions, never execute them.
enum WatchMotionSwipeGeometry {
    static func isHorizontal(_ x: CGFloat, _ y: CGFloat) -> Bool {
        abs(x) >= 12 && abs(x) > abs(y) * 1.35
    }
    static func reveal(width: CGFloat, opened: Bool, delta: CGFloat) -> CGFloat {
        max(0, min(width, (opened ? width : 0) + delta))
    }
    static func shouldOpen(width: CGFloat, opened: Bool, delta: CGFloat, projected: CGFloat) -> Bool {
        let actual = reveal(width: width, opened: opened, delta: delta)
        let prediction = reveal(width: width, opened: opened, delta: projected)
        if opened { return actual > width * 0.50 && prediction > width * 0.35 }
        return actual >= min(50, width * 0.40) || (actual >= 18 && prediction >= width * 0.50)
    }
}

struct MotionTrackedAppSwipe: View {
    @Binding var isOpen: Bool
    let actionWidth: CGFloat
    let row: AnyView
    let actions: AnyView
    @GestureState(resetTransaction: Transaction(animation: .interactiveSpring(response: 0.26, dampingFraction: 0.86))) private var drag: CGFloat = 0
    @Environment(\.layoutDirection) private var direction
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var sign: CGFloat { direction == .rightToLeft ? 1 : -1 }
    private var reveal: CGFloat { WatchMotionSwipeGeometry.reveal(width: actionWidth, opened: isOpen, delta: drag) }
    private var spring: Animation? { reduceMotion ? nil : .interactiveSpring(response: 0.26, dampingFraction: 0.86) }

    private func settle(_ opened: Bool) {
        withAnimation(spring) { isOpen = opened }
    }

    var body: some View {
        row
            .contentShape(Rectangle())
            .offset(x: sign * reveal)
            .overlay(alignment: .trailing) {
                // Fixed width buttons, clipped to the finger's reveal.
                actions.frame(width: actionWidth)
                    .frame(width: reveal, alignment: .trailing)
                    .clipped()
                    .clipShape(RoundedRectangle(cornerRadius: 13))
                    .contentShape(Rectangle())
                    .allowsHitTesting(isOpen && abs(drag) < 1)
                    .accessibilityHidden(!isOpen)
            }
            .clipped()
            .simultaneousGesture(DragGesture(minimumDistance: 14, coordinateSpace: .global)
                .updating($drag) { value, state, transaction in
                    let x = value.translation.width, y = value.translation.height
                    guard WatchMotionSwipeGeometry.isHorizontal(x, y) else { return }
                    transaction.animation = nil
                    state = sign * x
                }
                .onEnded { value in
                    let x = value.translation.width, y = value.translation.height
                    guard WatchMotionSwipeGeometry.isHorizontal(x, y) else { return }
                    settle(WatchMotionSwipeGeometry.shouldOpen(width: actionWidth, opened: isOpen,
                        delta: sign * x, projected: sign * value.predictedEndTranslation.width))
                })
            .animation(spring, value: isOpen)
            .transaction { if reduceMotion { $0.animation = nil; $0.disablesAnimations = true } }
            .accessibilityAction(named: Text("remove")) { settle(true) }
    }
}
