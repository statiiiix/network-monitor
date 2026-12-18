// The log: one row for each new connection.

import SwiftUI

struct LogTable: View {
    @EnvironmentObject private var monitor: Monitor
    @Binding var filter: Filter?
    let search: String
    @State private var order = [KeyPathComparator(\LogLine.id, order: .reverse)]

    var body: some View {
        let rows = visibleLines
        Table(rows, selection: $monitor.selection, sortOrder: $order) {
            TableColumn("Time", value: \.id) { line in
                Text(line.clock).monospacedDigit()
                    .foregroundColor(.secondary)
            }
            .width(min: 78, ideal: 80, max: 90)

            TableColumn("App", value: \.app) { line in
                HStack(spacing: 6) {
                    AppIcon(name: line.app, path: line.path, size: 16)
                    if line.simulated {
                        ViewThatFits(in: .horizontal) {
                            HStack(spacing: 6) { Text(line.app).fixedSize(); SimulatedTag() }
                            HStack(spacing: 6) { Text(line.app); SimulatedTag(short: true) }
                        }
                    } else {
                        Text(line.app).truncationMode(.middle)
                    }
                }
                .help(line.simulated ? "\(line.app), made up by the simulation" : line.app)
            }
            .width(min: 125, ideal: 205)

            TableColumn("Protocol", value: \.protocol)
                .width(min: 70, ideal: 100, max: 130)

            TableColumn("Website or Address", value: \.destination) { line in
                Text(line.destination).truncationMode(.middle)
                    .help(line.name.isEmpty ? line.ip : line.name)
            }
            .width(min: 100, ideal: 130)

            TableColumn("Status", value: \.status.rawValue) { line in
                StatusLabel(status: line.status, plain: monitor.selection == line.id)
            }
            .width(min: 102, ideal: 102, max: 130)
        }
        .contextMenu(forSelectionType: LogLine.ID.self) { ids in
            if let line = monitor.lines.first(where: { ids.contains($0.id) }) {
                Button("Show Only \(line.app)") { filter = .app(line.app) }
                Divider()
                Button("Copy Address") { copy(line.ip) }
                if !line.name.isEmpty {
                    Button("Copy Website Name") { copy(line.name) }
                }
            }
        }
        .overlay {
            if rows.isEmpty {
                empty
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(Color(nsColor: .controlBackgroundColor))
            }
        }
    }

    private var visibleLines: [LogLine] {
        let words = search.trimmingCharacters(in: .whitespaces)
        return monitor.lines.filter { line in
            switch filter {
            case .warnings: guard line.status == .suspicious else { return false }
            case .app(let name): guard line.app == name else { return false }
            default: break
            }
            return words.isEmpty || [line.app, line.protocol, line.ip, line.name]
                .contains { $0.localizedCaseInsensitiveContains(words) }
        }
        .sorted(using: order)
    }

    @ViewBuilder private var empty: some View {
        if !search.isEmpty {
            EmptyMessage(icon: "magnifyingglass", title: "No results",
                         message: "Nothing in the log matches “\(search)”.")
        } else if filter == .warnings {
            EmptyMessage(icon: "checkmark.shield", title: "No warnings",
                         message: "Suspicious connections will appear here. To see an example, choose an attack from Simulate in the toolbar.")
        } else if monitor.problem == nil {
            EmptyMessage(icon: "antenna.radiowaves.left.and.right",
                         title: monitor.state.paused ? "Paused" : "Waiting for new connections",
                         message: monitor.state.paused
                            ? "Click Resume to start watching again."
                            : "Open a website or an app, and it will appear here.")
        }
    }

    private func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
}

struct StatusLabel: View {
    let status: LogLine.Status
    var plain = false  // colors are hard to read on a selected row

    var body: some View {
        switch status {
        case .ok:
            Text("Normal").foregroundColor(plain ? .primary : .secondary)
        case .failed:
            Label("Failed", systemImage: "xmark.circle.fill")
                .foregroundColor(plain ? .primary : .failed)
        case .suspicious:
            Label("Suspicious", systemImage: "exclamationmark.triangle.fill")
                .foregroundColor(plain ? .primary : .warning)
        }
    }
}

extension Color {
    // Apple's red and orange are too pale for small text on white.
    static let warning = dark(.systemRed, light: NSColor(red: 0.76, green: 0.10, blue: 0.08, alpha: 1))
    static let failed = dark(.systemOrange, light: NSColor(red: 0.64, green: 0.33, blue: 0, alpha: 1))

    private static func dark(_ dark: NSColor, light: NSColor) -> Color {
        Color(nsColor: NSColor(name: nil) { look in
            look.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? dark : light
        })
    }
}

struct SimulatedTag: View {
    var short = false  // only the symbol, for narrow columns

    var body: some View {
        Group {
            if short { Image(systemName: "theatermasks.fill") } else { Text("Simulated") }
        }
        .accessibilityLabel("Simulated")
        .font(.caption)
        .padding(.horizontal, 5)
        .padding(.vertical, 1)
        .background(Color.orange.opacity(0.22), in: Capsule())
        .fixedSize()
    }
}

private struct EmptyMessage: View {
    let icon, title, message: String

    var body: some View {
        VStack(spacing: 6) {
            Image(systemName: icon).font(.system(size: 32)).foregroundColor(.secondary)
                .padding(.bottom, 6)
                .accessibilityHidden(true)
            Text(title).font(.title3).fontWeight(.semibold)
            Text(message).foregroundColor(.secondary).multilineTextAlignment(.center)
        }
        .frame(maxWidth: 290)
        .padding()
    }
}
