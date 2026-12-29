import AppKit
import SwiftUI

/// The last steps of the connections. The text can be selected and copied.
struct LogView: View {
    @ObservedObject var model: Model

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text(tr("Log", "Protokoll")).font(.headline)
                Spacer()
                Button(tr("Copy", "Kopieren")) {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(model.log.map(logLine).joined(separator: "\n"), forType: .string)
                }
                .disabled(model.log.isEmpty)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            LogText(entries: model.log)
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
