// The window: sidebar on the left, log in the middle, details on the right.

import SwiftUI

/// What the sidebar can filter the log by.
enum Filter: Hashable {
    case all, warnings, app(String)
}

struct MainView: View {
    @EnvironmentObject private var monitor: Monitor
    @Environment(\.openWindow) private var openWindow
    @State private var filter: Filter? = .all
    @State private var search = ""
    @AppStorage("showDetails") private var showDetails = true

    var body: some View {
        NavigationSplitView {
            Sidebar(filter: $filter)
                .navigationSplitViewColumnWidth(min: 220, ideal: 225, max: 300)
        } detail: {
            HStack(spacing: 0) {
                VStack(spacing: 0) {
                    Banners()
                    LogTable(filter: $filter, search: search)
                }
                .frame(minWidth: 400)
                if showDetails {
                    Divider()
                    Details(filter: $filter).frame(width: 280)
                }
            }
            .navigationTitle(title)
            .navigationSubtitle(subtitle)
            .toolbar { toolbar }
            .searchable(text: $search, prompt: "App, website or protocol")
        }
        .onAppear { Notifier.shared.openWindow = { openWindow(id: "main") } }
        .onChange(of: monitor.apps.map(\.name)) { names in
            // The chosen app may disappear when the log is cleared.
            if case .app(let name) = filter, !names.contains(name) { filter = .all }
        }
    }

    private var title: String {
        switch filter {
        case .warnings: return "Warnings"
        case .app(let name): return name
        default: return "All Activity"
        }
    }

    private var subtitle: String {
        if monitor.problem != nil { return "Not watching" }
        if monitor.state.paused { return "Paused" }
        if monitor.state.attack != nil {
            return monitor.state.finished ? "Simulation finished" : "Simulation running"
        }
        return "Watching your network"
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItemGroup {
            Button { monitor.togglePause() } label: {
                if monitor.state.paused {
                    Label("Resume", systemImage: "play.fill")
                } else {
                    Label("Pause", systemImage: "pause.fill")
                }
            }
            .help(monitor.state.paused ? "Start watching again" : "Stop adding new lines")
            .disabled(monitor.problem != nil)

            Button { monitor.clear() } label: { Label("Clear Log", systemImage: "trash") }
                .help("Remove every line from the log")
                .disabled(monitor.lines.isEmpty)

            Menu { AttackButtons() } label: {
                Label("Simulate", systemImage: "theatermasks").labelStyle(.titleAndIcon)
            }
            .help("Show what an attack would look like")
            .disabled(monitor.problem != nil)

            Button { showDetails.toggle() } label: {
                Label("Details", systemImage: "sidebar.trailing")
            }
            .help(showDetails ? "Hide details" : "Show details")
        }
    }
}

/// The list of fake attacks, used by the toolbar and the menu bar.
struct AttackButtons: View {
    @EnvironmentObject private var monitor: Monitor

    var body: some View {
        ForEach(monitor.attacks.dropLast(), id: \.self) { attack in
            Button(attack) { monitor.simulate(attack) }
        }
        if let all = monitor.attacks.last {
            Divider()
            Button(all) { monitor.simulate(all) }
        }
    }
}

/// Messages above the log. Usually there are none.
private struct Banners: View {
    @EnvironmentObject private var monitor: Monitor
    @ObservedObject private var notifier = Notifier.shared

    var body: some View {
        if let problem = monitor.problem {
            Banner(icon: "xmark.octagon.fill", color: .red,
                   title: "Not watching", message: problem) {
                Button("Try Again") { monitor.startEngine() }
            }
        } else if let attack = monitor.state.attack {
            Banner(icon: "theatermasks.fill", color: .orange,
                   title: monitor.state.finished ? "Simulation finished" : "Simulation: \(attack)",
                   message: "The attack is made up. Your real connections are still shown.") {
                if monitor.state.finished {
                    Button("Run Again") { monitor.simulate(attack) }
                }
                Button(monitor.state.finished ? "Back to Live" : "Stop") { monitor.goLive() }
            }
        }
        if notifier.blocked {
            Banner(icon: "bell.slash.fill", color: .secondary,
                   title: "Notifications are off",
                   message: "Warnings will only appear in this window.") {
                Button("Open Settings") {
                    NSWorkspace.shared.open(URL(string:
                        "x-apple.systempreferences:com.apple.Notifications-Settings.extension")!)
                }
            }
        }
    }
}

private struct Banner<Buttons: View>: View {
    let icon: String
    let color: Color
    let title, message: String
    @ViewBuilder let buttons: Buttons

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: icon).font(.title3).foregroundColor(color)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                Text(title).fontWeight(.semibold)
                Text(message).font(.callout).foregroundColor(.secondary)
            }
            .lineLimit(2)
            Spacer(minLength: 8)
            buttons.fixedSize()
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
        .background(color.opacity(0.12))
        Divider()
    }
}
