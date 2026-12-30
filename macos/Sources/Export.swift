import AppKit
import CryptoKit

/// Lets an administrator allow the export with this ticket, see ipc.Export. The
/// system asks for the password. Returns false if the user cancels. Used on the
/// main thread.
func allowExport(_ ticket: Data) throws -> Bool {
    let hash = SHA256.hash(data: ticket).map { String(format: "%02x", $0) }.joined()
    let prompt = tr("DualGuard wants to export the profiles with their secret keys.",
                    "DualGuard möchte die Profile mit ihren geheimen Schlüsseln exportieren.")
    let source = """
    do shell script "/Library/PrivilegedHelperTools/io.github.majes-git.dualguard allow-export \(hash)" \
    with prompt "\(prompt)" with administrator privileges
    """
    var problem: NSDictionary?
    NSApp.activate(ignoringOtherApps: true)
    NSAppleScript(source: source)?.executeAndReturnError(&problem)
    guard let problem else { return true }
    if problem[NSAppleScript.errorNumber] as? Int == -128 { return false }
    throw ServiceError(code: "other", message: problem[NSAppleScript.errorMessage] as? String ?? "\(problem)")
}

func newTicket() -> Data { SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) } }

/// The least number of characters for an export, see ipc.MinPassword.
private let minPassword = 12

/// Asks for a password, for a new one twice. Returns nil if the user cancels.
func askArchivePassword(_ title: String, hint: String, isNew: Bool) -> String? {
    let alert = NSAlert()
    alert.messageText = title
    alert.informativeText = hint
    let accept = alert.addButton(withTitle: tr("Continue", "Weiter"))
    alert.addButton(withTitle: tr("Cancel", "Abbrechen"))
    let form = PasswordForm(isNew: isNew)
    form.onChange = { accept.isEnabled = $0 }
    accept.isEnabled = false
    alert.accessoryView = form
    alert.window.initialFirstResponder = form.first
    NSApp.activate(ignoringOtherApps: true)
    return alert.runModal() == .alertFirstButtonReturn && form.isValid ? form.first.stringValue : nil
}

private final class PasswordForm: NSView, NSTextFieldDelegate {
    let first = NSSecureTextField(), second = NSSecureTextField()
    private let problem = NSTextField(labelWithString: "")
    private let isNew: Bool
    var onChange: ((Bool) -> Void)?

    init(isNew: Bool) {
        self.isNew = isNew
        super.init(frame: NSRect(x: 0, y: 0, width: 260, height: isNew ? 82 : 24))
        first.frame = NSRect(x: 0, y: isNew ? 58 : 0, width: 260, height: 24)
        first.placeholderString = tr("Password", "Passwort")
        first.delegate = self
        addSubview(first)
        guard isNew else { return }
        second.frame = NSRect(x: 0, y: 26, width: 260, height: 24)
        second.placeholderString = tr("Repeat the password", "Passwort wiederholen")
        second.delegate = self
        problem.frame = NSRect(x: 0, y: 0, width: 260, height: 18)
        problem.font = .systemFont(ofSize: NSFont.smallSystemFontSize)
        problem.textColor = .secondaryLabelColor
        addSubview(second)
        addSubview(problem)
        first.nextKeyView = second
        update()
    }

    required init?(coder: NSCoder) { nil }

    private var text: String? {
        if !isNew { return first.stringValue.isEmpty ? "" : nil }
        if first.stringValue.unicodeScalars.count < minPassword {
            return tr("At least \(minPassword) characters.", "Mindestens \(minPassword) Zeichen.")
        }
        if first.stringValue != second.stringValue {
            return tr("The passwords are not the same yet.", "Die Passwörter stimmen noch nicht überein.")
        }
        return nil
    }

    var isValid: Bool { text == nil }

    private func update() {
        problem.stringValue = text ?? ""
        onChange?(isValid)
    }

    func controlTextDidChange(_ notification: Notification) { update() }
}
