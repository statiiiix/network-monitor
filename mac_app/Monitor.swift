// Runs network_monitor.py in the background and keeps what it reports.
// They talk in JSON, one message per line.

import AppKit

/// One line in the log.
struct LogLine: Identifiable, Decodable {
    enum Status: String, Decodable { case ok, failed, suspicious }

    let id: Int
    let time: Double
    let app, path, `protocol`, ip: String
    let port: Int
    var site, name: String
    let status: Status
    let simulated, newAlert: Bool
    let title: String
    let reasons: [String]
    let advice, about: String

    var clock: String {
        Date(timeIntervalSince1970: time).formatted(date: .omitted, time: .standard)
    }
    var destination: String { site.isEmpty ? ip : site }
}

/// What Python is doing right now.
struct EngineState: Decodable, Equatable {
    var attack: String?
    var paused = false
    var finished = false
    var devices = 0
    var protection = "off"  // off, asking or on
}

struct AppCount: Identifiable {
    let name, path: String
    let count, warnings: Int
    var id: String { name }
}

final class Monitor: ObservableObject {
    static let shared = Monitor()
    private static let maxLines = 2000

    @Published private(set) var lines: [LogLine] = []  // newest first
    @Published private(set) var apps: [AppCount] = []  // most active first
    @Published private(set) var warningCount = 0
    @Published private(set) var state = EngineState()
    @Published private(set) var attacks: [String] = []
    @Published private(set) var problem: String?       // why Python stopped
    @Published var selection: LogLine.ID?

    private var process: Process?
    private var input: FileHandle?
    private var unfinished = Data()  // the start of a message still arriving

    var selectedLine: LogLine? {
        selection.flatMap { id in lines.first { $0.id == id } }
    }

    // MARK: Buttons

    func simulate(_ attack: String) { send(["do": "simulate", "attack": attack]) }
    func goLive() { send(["do": "live"]) }
    func togglePause() { send(["do": state.paused ? "resume" : "pause"]) }
    func turnOnFullProtection() { send(["do": "protect"]) }

    func clear() {
        lines = []
        selection = nil
        countApps()
    }

    // MARK: Talking to Python

    func startEngine() {
        guard let python = Bundle.main.object(forInfoDictionaryKey: "PythonPath") as? String,
              let script = Bundle.main.path(forResource: "network_monitor", ofType: "py")
        else {
            problem = "Part of the app is missing. Run build_app.sh again."
            return
        }
        let process = Process(), output = Pipe(), input = Pipe()
        process.executableURL = URL(fileURLWithPath: python)
        process.arguments = ["-I", script, "--json"]
        process.standardOutput = output
        process.standardInput = input
        output.fileHandleForReading.readabilityHandler = { handle in
            let data = handle.availableData
            if data.isEmpty { handle.readabilityHandler = nil }
            DispatchQueue.main.async { self.receive(data) }
        }
        process.terminationHandler = { _ in
            DispatchQueue.main.async {
                self.problem = "The part that watches the network stopped."
            }
        }
        do {
            try process.run()
            self.process = process
            self.input = input.fileHandleForWriting
            unfinished = Data()
            state = EngineState()
            problem = nil
        } catch {
            problem = "Python could not be started. Install Python 3, then run build_app.sh again."
        }
    }

    private func send(_ command: [String: String]) {
        guard let data = try? JSONEncoder().encode(command) else { return }
        try? input?.write(contentsOf: data + Data("\n".utf8))
    }

    private struct Header: Decodable { let type: String }
    private struct Attacks: Decodable { let names: [String] }
    private struct Name: Decodable { let ip, name, site: String }
    private struct Note: Decodable { let title, message: String; let warning: Bool }

    private func receive(_ data: Data) {
        unfinished += data
        var messages = unfinished.split(separator: 10, omittingEmptySubsequences: false)
        unfinished = Data(messages.removeLast())

        // Change the log once per batch, so the table only redraws once.
        var log = lines, changed = false, warning: LogLine.ID?
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        for message in messages {
            guard let type = try? decoder.decode(Header.self, from: message).type else { continue }
            switch type {
            case "line":
                guard let line = try? decoder.decode(LogLine.self, from: message) else { continue }
                log.insert(line, at: 0)
                changed = true
                if line.newAlert { warning = line.id }
            case "name":
                guard let found = try? decoder.decode(Name.self, from: message) else { continue }
                for i in log.indices where log[i].ip == found.ip && !log[i].simulated {
                    log[i].name = found.name
                    log[i].site = found.site
                }
                changed = true
            case "clear":
                log = []
                warning = nil
                selection = nil
                changed = true
            case "state":
                state = (try? decoder.decode(EngineState.self, from: message)) ?? state
            case "notify":
                guard let note = try? decoder.decode(Note.self, from: message) else { continue }
                Notifier.shared.send(note.title, note.message, warning: note.warning)
            case "attacks":
                attacks = (try? decoder.decode(Attacks.self, from: message).names) ?? []
            default:
                break
            }
        }
        if changed {
            lines = Array(log.prefix(Self.maxLines))
            countApps()
        }
        // Show a new warning, once the table has had time to add its row.
        if let warning {
            DispatchQueue.main.async { self.selection = warning }
        }
    }

    private func countApps() {
        warningCount = lines.filter { $0.status == .suspicious }.count
        apps = Dictionary(grouping: lines, by: \.app)
            .map { name, lines in
                AppCount(name: name, path: lines[0].path, count: lines.count,
                         warnings: lines.filter { $0.status == .suspicious }.count)
            }
            .sorted { ($0.count, $1.name) > ($1.count, $0.name) }
    }
}
