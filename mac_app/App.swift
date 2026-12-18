// The Mac app: its window, menus and what happens when it opens or closes.

import SwiftUI

@main
enum Main {
    static func main() {
        signal(SIGPIPE, SIG_IGN)  // don't crash if Python stops first
        if CommandLine.arguments.contains("--check-notifications") {
            Notifier.printStatusAndExit()
        }
        NetworkMonitorApp.main()
    }
}

struct NetworkMonitorApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var monitor = Monitor.shared

    var body: some Scene {
        Window("Network Monitor", id: "main") {
            MainView()
                .environmentObject(monitor)
                .frame(minWidth: 1100, minHeight: 480)
        }
        .defaultSize(width: 1220, height: 720)
        .windowToolbarStyle(.unified)
        .commands {
            CommandGroup(replacing: .newItem) {}
            SidebarCommands()
            CommandMenu("Monitor") {
                Button(monitor.state.paused ? "Resume" : "Pause") { monitor.togglePause() }
                    .keyboardShortcut("p")
                Button("Clear Log") { monitor.clear() }
                    .keyboardShortcut("k")
                    .disabled(monitor.lines.isEmpty)
                Divider()
                Menu("Simulate an Attack") { AttackButtons().environmentObject(monitor) }
                Button("Stop Simulation") { monitor.goLive() }
                    .keyboardShortcut(".")
                    .disabled(monitor.state.attack == nil)
            }
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    private var activity: NSObjectProtocol?

    func applicationDidFinishLaunching(_ notification: Notification) {
        // Keep scanning at full speed while the window is closed.
        activity = ProcessInfo.processInfo.beginActivity(
            options: .userInitiatedAllowingIdleSystemSleep,
            reason: "Watching the network")
        Notifier.shared.start()
        Monitor.shared.startEngine()
    }

    // Closing the window keeps the app watching.
    func applicationShouldTerminateAfterLastWindowClosed(_ app: NSApplication) -> Bool {
        false
    }

    func applicationDidBecomeActive(_ notification: Notification) {
        Notifier.shared.refreshStatus()
    }
}
