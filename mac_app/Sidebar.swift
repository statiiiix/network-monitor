// The sidebar: what to show in the log, and how well this Mac is protected.

import SwiftUI

struct Sidebar: View {
    @EnvironmentObject private var monitor: Monitor
    @Binding var filter: Filter?
    @State private var explainProtection = false

    var body: some View {
        List(selection: $filter) {
            Section("Log") {
                Label("All Activity", systemImage: "list.bullet")
                    .badge(monitor.lines.count)
                    .tag(Filter.all)
                Label("Warnings", systemImage: "exclamationmark.triangle")
                    .badge(monitor.warningCount)
                    .tag(Filter.warnings)
            }
            Section("Apps") {
                ForEach(monitor.apps) { app in
                    Label {
                        Text(app.name).lineLimit(1).truncationMode(.middle)
                    } icon: {
                        AppIcon(name: app.name, path: app.path, size: 18)
                    }
                    .badge(app.count)
                    .tag(Filter.app(app.name))
                    .help(app.name)
                }
            }
        }
        .safeAreaInset(edge: .bottom, spacing: 0) { footer }
    }

    private var footer: some View {
        VStack(alignment: .leading, spacing: 0) {
            Divider()
            VStack(alignment: .leading, spacing: 8) {
                Label(devices, systemImage: "wifi")
                    .help("Other devices that answered on this wifi")
                Button { explainProtection = true } label: {
                    Label(protection, systemImage:
                            monitor.state.protection == "on" ? "checkmark.shield" : "shield")
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help("See what Full Protection does")
                .popover(isPresented: $explainProtection, arrowEdge: .trailing) {
                    ProtectionInfo()
                }
            }
            .font(.callout)
            .foregroundColor(.secondary)
            .padding(.horizontal, 16)
            .padding(.vertical, 11)
        }
    }

    private var devices: String {
        switch monitor.state.devices {
        case 0: return "No other devices seen"
        case 1: return "1 other device"
        default: return "\(monitor.state.devices) other devices"
        }
    }

    private var protection: String {
        switch monitor.state.protection {
        case "on": return "Full Protection is on"
        case "asking": return "Waiting for password…"
        default: return "Standard protection"
        }
    }
}

private struct ProtectionInfo: View {
    @EnvironmentObject private var monitor: Monitor

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Full Protection").font(.headline)
            Text("Also notices connections that were refused, such as a port scan "
                 + "where every port is closed. It reads only the first packet of "
                 + "each connection, never the contents.")
                .fixedSize(horizontal: false, vertical: true)
            if monitor.state.protection == "on" {
                Label("On until you quit the app", systemImage: "checkmark.circle.fill")
                    .foregroundColor(.green)
            } else {
                Button("Turn On…") { monitor.turnOnFullProtection() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(monitor.state.protection == "asking")
                Text("macOS will ask for an admin password.")
                    .font(.callout).foregroundColor(.secondary)
            }
        }
        .padding(16)
        .frame(width: 290, alignment: .leading)
    }
}

/// The app's real icon, or a symbol for things that aren't apps.
struct AppIcon: View {
    let name, path: String
    let size: CGFloat

    private static var cache: [String: NSImage] = [:]

    var body: some View {
        if path.isEmpty {
            Image(systemName: symbol)
                .font(.system(size: size * 0.72))
                .foregroundColor(.secondary)
                .frame(width: size, height: size)
                .accessibilityHidden(true)
        } else {
            Image(nsImage: icon).resizable().frame(width: size, height: size)
                .accessibilityHidden(true)
        }
    }

    private var symbol: String {
        if name.lowercased().contains("device") { return "laptopcomputer" }
        if name.lowercased().contains("router") { return "wifi.router" }
        return "gearshape"
    }

    private var icon: NSImage {
        if let found = Self.cache[path] { return found }
        let icon = NSWorkspace.shared.icon(
            forFile: URL(fileURLWithPath: path).resolvingSymlinksInPath().path)
        Self.cache[path] = icon
        return icon
    }
}
