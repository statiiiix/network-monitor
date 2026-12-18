// The panel on the right: the selected line, or the most active apps.

import Charts
import SwiftUI

struct Details: View {
    @EnvironmentObject private var monitor: Monitor
    @Binding var filter: Filter?

    var body: some View {
        ScrollView {
            Group {
                if let line = monitor.selectedLine {
                    LineDetails(line: line, recent: recent(line)) { filter = .app(line.app) }
                } else {
                    Overview(apps: Array(monitor.apps.prefix(5)))
                }
            }
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private func recent(_ line: LogLine) -> [LogLine] {
        Array(monitor.lines.filter { $0.app == line.app && $0.id != line.id }.prefix(5))
    }
}

private struct Overview: View {
    let apps: [AppCount]

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Most Active Apps").font(.headline)
            if apps.isEmpty {
                Text("No activity yet.").foregroundColor(.secondary)
            } else {
                Chart(apps) { app in
                    BarMark(x: .value("Connections", app.count),
                            y: .value("App", app.name), height: 12)
                        .cornerRadius(3)
                        .annotation(position: .trailing) {
                            Text("\(app.count)").font(.callout).monospacedDigit()
                                .foregroundColor(.secondary)
                        }
                }
                .chartXAxis(.hidden)
                .chartYAxis {
                    AxisMarks(preset: .extended, position: .leading) { value in
                        AxisValueLabel {
                            Text(value.as(String.self) ?? "").font(.callout)
                                .foregroundColor(.primary).lineLimit(1)
                                .truncationMode(.middle)
                                .frame(width: 100, alignment: .leading)
                        }
                    }
                }
                .frame(height: CGFloat(apps.count) * 27)
                Text("New connections in the log").font(.callout).foregroundColor(.secondary)
            }
            Divider().padding(.vertical, 6)
            Text("Select a line in the log to see where it went and whether it is safe.")
                .foregroundColor(.secondary)
        }
    }
}

private struct LineDetails: View {
    let line: LogLine
    let recent: [LogLine]
    let showApp: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            header
            if line.status == .suspicious {
                Part("Why It Is Suspicious") {
                    ForEach(line.reasons, id: \.self) { reason in
                        HStack(alignment: .firstTextBaseline, spacing: 8) {
                            Image(systemName: "exclamationmark.circle.fill")
                                .foregroundColor(.red).accessibilityHidden(true)
                            Text(reason).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
                Part("What to Do") {
                    Text(line.advice).fixedSize(horizontal: false, vertical: true)
                }
            } else {
                Text(line.about).fixedSize(horizontal: false, vertical: true)
            }
            Part("Connection") { facts }
            if !recent.isEmpty {
                Part("More From \(line.app)") {
                    ForEach(recent) { RecentRow(line: $0) }
                    Button("Show All", action: showApp).controlSize(.small)
                }
            }
        }
        .textSelection(.enabled)
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                AppIcon(name: line.app, path: line.path, size: 36)
                VStack(alignment: .leading, spacing: 2) {
                    Text(line.app).font(.title3).fontWeight(.semibold).lineLimit(2)
                    StatusLabel(status: line.status)
                }
            }
            if !line.title.isEmpty { Text(line.title).font(.headline) }
            if line.simulated {
                Label {
                    Text("Made up by the simulation").foregroundColor(.secondary)
                } icon: {
                    Image(systemName: "theatermasks.fill").foregroundColor(.orange)
                }
                .font(.callout)
            }
        }
    }

    private var facts: some View {
        Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 6) {
            fact("Time", line.clock)
            fact("Protocol", line.protocol)
            if !line.name.isEmpty { fact("Website", line.name) }
            fact("Address", line.ip)
            if line.port > 0 { fact("Port", String(line.port)) }
        }
    }

    private func fact(_ name: String, _ value: String) -> some View {
        GridRow {
            Text(name).foregroundColor(.secondary)
            Text(value).fixedSize(horizontal: false, vertical: true)
        }
    }
}

private struct RecentRow: View {
    let line: LogLine

    var body: some View {
        HStack(spacing: 6) {
            Text(line.clock)
                .monospacedDigit().foregroundColor(.secondary)
            Text(line.protocol).lineLimit(1)
            Spacer(minLength: 4)
            Text(line.destination).lineLimit(1).truncationMode(.middle)
                .foregroundColor(line.status == .suspicious ? .warning : .secondary)
        }
        .font(.callout)
    }
}

private struct Part<Content: View>: View {
    let title: String
    let content: Content

    init(_ title: String, @ViewBuilder content: () -> Content) {
        self.title = title
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            Text(title).font(.headline)
            content
        }
    }
}
