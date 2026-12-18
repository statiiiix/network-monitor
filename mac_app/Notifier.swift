// Sends notifications under the app's own name and icon.

import AppKit
import UserNotifications

final class Notifier: NSObject, ObservableObject, UNUserNotificationCenterDelegate {
    static let shared = Notifier()
    @Published private(set) var blocked = false
    var openWindow: () -> Void = {}  // set by the window when it first appears
    private let center = UNUserNotificationCenter.current()

    func start() {
        center.delegate = self
        center.requestAuthorization(options: [.alert, .sound]) { _, _ in
            self.refreshStatus()
        }
    }

    func refreshStatus() {
        center.getNotificationSettings { settings in
            DispatchQueue.main.async {
                let blocked = settings.authorizationStatus == .denied
                if blocked != self.blocked { self.blocked = blocked }
            }
        }
    }

    func send(_ title: String, _ message: String, warning: Bool) {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = message
        content.threadIdentifier = warning ? "warnings" : "activity"
        if warning { content.sound = .default }
        center.add(UNNotificationRequest(
            identifier: UUID().uuidString, content: content, trigger: nil))
    }

    // macOS hides an app's notifications while it is in front, unless we ask.
    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler done: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        done([.banner, .list, .sound])
    }

    // Clicking a notification opens the window again.
    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler done: @escaping () -> Void
    ) {
        DispatchQueue.main.async {
            self.openWindow()
            NSApp.activate(ignoringOtherApps: true)
            done()
        }
    }

    /// "Network Monitor --check-notifications" prints the permission and exits.
    static func printStatusAndExit() -> Never {
        let center = UNUserNotificationCenter.current()
        center.getNotificationSettings { settings in
            let names = ["not answered yet", "blocked", "allowed"]
            let value = settings.authorizationStatus.rawValue
            print("Permission:", value < names.count ? names[value] : "other")
            center.getDeliveredNotifications { delivered in
                for item in delivered.sorted(by: { $0.date < $1.date }) {
                    print("-", item.request.content.title, "|", item.request.content.body)
                }
                exit(0)
            }
        }
        RunLoop.main.run(until: Date(timeIntervalSinceNow: 10))
        exit(1)
    }
}
