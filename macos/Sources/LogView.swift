import AppKit
import SwiftUI

/// The last steps of the connections, hidden until the user wants them. The text
/// can be selected and copied.
struct LogView: View {
    static let height: CGFloat = 170

    @ObservedObject var model: Model
    @Binding var visible: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Button(action: toggle) {
                    HStack(spacing: 5) {
                        Image(systemName: visible ? "chevron.down" : "chevron.right").frame(width: 12)
                        Text(tr("Log", "Protokoll")).font(.headline)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help(visible ? tr("Hide the log", "Protokoll ausblenden") : tr("Show the log", "Protokoll einblenden"))
                Spacer()
                if visible {
                    Button(tr("Clear", "Leeren"), action: model.clearLog)
                        .disabled(model.log.isEmpty)
                        .help(tr("Empties this window. The log file stays.", "Leert nur diese Anzeige. Die Logdatei bleibt."))
                    Button(tr("Copy", "Kopieren")) {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(model.log.map(logLine).joined(separator: "\n"), forType: .string)
                    }
                    .disabled(model.log.isEmpty)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            if visible {
                LogText(entries: model.log).frame(height: LogView.height)
            }
        }
    }

    /// Changes the height of the window as well, so that the details keep their
    /// space.
    private func toggle() {
        let window = NSApp.keyWindow
        visible.toggle()
        guard let window, !window.styleMask.contains(.fullScreen) else { return }
        let change = visible ? LogView.height : -LogView.height
        DispatchQueue.main.async { // after the new layout
            var frame = window.frame
            frame.size.height += change
            frame.origin.y -= change
            if let screen = window.screen?.visibleFrame {
                frame.size.height = min(frame.size.height, screen.height)
                frame.origin.y = max(frame.origin.y, screen.minY)
            }
            window.setFrame(frame, display: true)
        }
    }
}

private let logTime: DateFormatter = {
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: "en_US_POSIX")
    formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
    return formatter
}()

private func logLine(_ entry: LogEntry) -> String {
    let time = logTime.string(from: Date(timeIntervalSince1970: Double(entry.time) / 1000))
    let profile = entry.profile.isEmpty ? "" : "[\(entry.profile)] "
    return "\(time)  \(profile)\(entry.level == "output" ? "  │ " : "")\(entry.text)"
}

private struct LogText: NSViewRepresentable {
    var entries: [LogEntry]

    final class Coordinator { var shown: Int64? }

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSTextView.scrollableTextView()
        if let text = scroll.documentView as? NSTextView {
            text.isEditable = false
            text.isRichText = false
            text.drawsBackground = true
            text.backgroundColor = .textBackgroundColor
            text.textContainerInset = NSSize(width: 6, height: 6)
            text.setAccessibilityLabel(tr("Log", "Protokoll"))
        }
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        guard let text = scroll.documentView as? NSTextView, context.coordinator.shown != entries.last?.id else { return }
        context.coordinator.shown = entries.last?.id
        // Whoever reads older lines wants to stay there.
        let atEnd = scroll.contentView.bounds.maxY >= text.frame.maxY - 20
        let all = NSMutableAttributedString()
        for entry in entries {
            let color: NSColor
            switch entry.level {
            case "error": color = .systemRed
            case "warning": color = .systemOrange
            case "output": color = .secondaryLabelColor
            default: color = .textColor
            }
            all.append(NSAttributedString(string: logLine(entry) + "\n", attributes: [
                .font: NSFont.monospacedSystemFont(ofSize: 11, weight: .regular), .foregroundColor: color,
            ]))
        }
        text.textStorage?.setAttributedString(all)
        if atEnd { text.scrollToEndOfDocument(nil) }
    }
}
