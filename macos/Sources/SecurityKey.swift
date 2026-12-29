import AppKit

/// A FIDO2 security key like a YubiKey. The command line program speaks with it,
/// see helper in cmd/dualguard/securitykey_unix.go.
final class SecurityKey {
    static let kind = "security_key" // see internal/biometric

    struct Request: Encodable {
        var action: String
        var pin: String?
        var profile: String?
        var message: Data?
        var credentials: [Data]?
        var lang = language
    }

    struct Response: Decodable {
        var touch: Bool?
        var error: String?
        var wrongPIN: Bool?
        var needsPIN: Bool?
        var credential: Data?
        var key: Data?
        var authData: Data?
        var signature: Data?

        enum CodingKeys: String, CodingKey {
            case touch, error, credential, key, signature
            case wrongPIN = "wrong_pin"
            case needsPIN = "needs_pin"
            case authData = "auth_data"
        }
    }

    private static let program = "/Library/PrivilegedHelperTools/io.github.majes-git.dualguard"
    private let process = Process()

    /// Blocks the thread until the key has answered.
    func run(_ request: Request) -> Response {
        let input = Pipe(), output = Pipe()
        process.executableURL = URL(fileURLWithPath: Self.program)
        process.arguments = ["security-key-helper"]
        process.standardInput = input
        process.standardOutput = output
        do {
            // Before the start, so that the program cannot be gone yet. It fits into the pipe.
            try input.fileHandleForWriting.write(contentsOf: JSONEncoder().encode(request))
            try input.fileHandleForWriting.close()
            try process.run()
        } catch {
            return Response(error: error.localizedDescription)
        }
        let lines = output.fileHandleForReading.readDataToEndOfFile().split(separator: 10)
        process.waitUntilExit()
        // The lines before the last one only say that the key waits.
        guard let last = lines.last, let response = try? JSONDecoder().decode(Response.self, from: Data(last)), response.touch != true else {
            return Response(error: tr("The security key does not answer.", "Der Sicherheitsschlüssel antwortet nicht."))
        }
        return response
    }

    /// Ends the blinking.
    func cancel() { if process.isRunning { process.terminate() } }
}

/// Shows that the key waits for a touch, while it does its work. Returns nil if
/// the user cancels. Used on the main thread.
func waitForSecurityKey(_ title: String, _ request: SecurityKey.Request) -> SecurityKey.Response? {
    let alert = NSAlert()
    alert.messageText = title
    alert.informativeText = tr("Touch the security key when it blinks.", "Berühre den Sicherheitsschlüssel, wenn er blinkt.")
    alert.addButton(withTitle: tr("Cancel", "Abbrechen"))
    let spinner = NSProgressIndicator(frame: NSRect(x: 0, y: 0, width: 236, height: 20))
    spinner.isIndeterminate = true
    spinner.startAnimation(nil)
    alert.accessoryView = spinner

    let key = SecurityKey()
    var response: SecurityKey.Response?
    var waiting = true
    DispatchQueue.global().async {
        let result = key.run(request)
        // The main queue may already run a block, which has opened this window.
        RunLoop.main.perform(inModes: [.default, .modalPanel]) {
            guard waiting else { return }
            response = result
            NSApp.stopModal()
            // The window only closes after an event.
            if let event = NSEvent.otherEvent(with: .applicationDefined, location: .zero, modifierFlags: [], timestamp: 0,
                                              windowNumber: 0, context: nil, subtype: 0, data1: 0, data2: 0) {
                NSApp.postEvent(event, atStart: true)
            }
        }
        CFRunLoopWakeUp(CFRunLoopGetMain())
    }
    NSApp.activate(ignoringOtherApps: true)
    alert.runModal()
    waiting = false
    alert.window.orderOut(nil)
    if response == nil { key.cancel() }
    return response
}

/// Asks for the PIN of the security key. Returns nil if the user cancels.
func askPIN(_ title: String, problem: String?) -> String? {
    let alert = NSAlert()
    alert.messageText = title
    alert.informativeText = problem ?? tr("Enter the PIN of your security key. Touch the key after that.",
                                          "Gib die PIN deines Sicherheitsschlüssels ein. Berühre ihn danach.")
    alert.addButton(withTitle: tr("Continue", "Weiter"))
    alert.addButton(withTitle: tr("Cancel", "Abbrechen"))
    let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 236, height: 24))
    alert.accessoryView = field
    alert.window.initialFirstResponder = field
    NSApp.activate(ignoringOtherApps: true)
    return alert.runModal() == .alertFirstButtonReturn ? field.stringValue : nil
}
