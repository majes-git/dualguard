import AppKit

/// Shows a box for each of the six digits. A code can be typed or pasted.
final class CodeField: NSView {
    var onChange: (String) -> Void = { _ in }
    private(set) var code = "" {
        didSet {
            needsDisplay = true
            NSAccessibility.post(element: self, notification: .valueChanged)
            onChange(code)
        }
    }
    private let length = 6
    private var hasFocus: Bool { window?.firstResponder === self }

    override init(frame: NSRect) {
        super.init(frame: frame)
        setAccessibilityElement(true)
        setAccessibilityRole(.textField)
        setAccessibilityLabel(tr("Six-digit code", "Sechsstelliger Code"))
        menu = NSMenu()
        menu?.addItem(withTitle: tr("Paste", "Einsetzen"), action: #selector(paste(_:)), keyEquivalent: "").target = self
    }

    required init?(coder: NSCoder) { fatalError("not used") }

    override func draw(_ dirtyRect: NSRect) {
        let gap: CGFloat = 6, middle: CGFloat = 8
        let width = (bounds.width - gap * CGFloat(length - 1) - middle) / CGFloat(length)
        let font = NSFont.monospacedDigitSystemFont(ofSize: 22, weight: .regular)
        let digits = Array(code)
        for i in 0..<length {
            let x = CGFloat(i) * (width + gap) + (i < length / 2 ? 0 : middle)
            let current = hasFocus && i == min(digits.count, length - 1)
            let line: CGFloat = current ? 2 : 1
            let box = NSRect(x: x, y: 0, width: width, height: bounds.height).insetBy(dx: line / 2, dy: line / 2)
            let path = NSBezierPath(roundedRect: box, xRadius: 6, yRadius: 6)
            path.lineWidth = line
            NSColor.textBackgroundColor.setFill()
            path.fill()
            (current ? NSColor.controlAccentColor : NSColor.tertiaryLabelColor).setStroke()
            path.stroke()
            guard i < digits.count else { continue }
            let digit = NSAttributedString(string: String(digits[i]), attributes: [.font: font, .foregroundColor: NSColor.labelColor])
            let size = digit.size()
            digit.draw(at: NSPoint(x: box.midX - size.width / 2, y: box.midY - size.height / 2))
        }
    }

    // MARK: Input

    override var acceptsFirstResponder: Bool { true }
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
    override func mouseDown(with event: NSEvent) { window?.makeFirstResponder(self) }

    override func becomeFirstResponder() -> Bool {
        needsDisplay = true
        return super.becomeFirstResponder()
    }

    override func resignFirstResponder() -> Bool {
        needsDisplay = true
        return super.resignFirstResponder()
    }

    override func keyDown(with event: NSEvent) {
        if event.specialKey == .delete {
            // with the Command or Option key everything goes
            code = event.modifierFlags.isDisjoint(with: [.command, .option]) ? String(code.dropLast()) : ""
        } else if !event.modifierFlags.contains(.command), let digits = event.characters.map(onlyDigits(in:)), !digits.isEmpty {
            insert(digits)
        } else {
            super.keyDown(with: event) // Return, Escape and Tab
        }
    }

    @objc func paste(_ sender: Any?) {
        let digits = onlyDigits(in: NSPasteboard.general.string(forType: .string) ?? "")
        if digits.isEmpty { NSSound.beep() } else { insert(digits) }
    }

    /// A whole code replaces what is there.
    private func insert(_ digits: String) {
        code = String((digits.count >= length ? digits : code + digits).prefix(length))
    }

    private func onlyDigits(in text: String) -> String {
        text.filter { ("0"..."9").contains($0) }
    }

    // MARK: Accessibility

    override func accessibilityValue() -> Any? { code }

    override func setAccessibilityValue(_ value: Any?) {
        code = String(onlyDigits(in: value as? String ?? "").prefix(length))
    }
}
