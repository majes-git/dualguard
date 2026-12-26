import AppKit
import Combine

/// The state of the service and everything the user can do with it. Used on
/// the main thread only.
final class Model: ObservableObject {
    @Published private(set) var status: Status?
    @Published private(set) var busy = false

    private var timer: Timer?
    private var polling = false

    func start() {
        poll()
        let timer = Timer(timeInterval: 1, repeats: true) { [weak self] _ in self?.poll() }
        RunLoop.main.add(timer, forMode: .common) // also while the menu is open
        self.timer = timer
    }

    private func poll() {
        guard !polling else { return }
        polling = true
        DispatchQueue.global().async {
            let status = (try? Service.call(Request(command: "status")))?.status
            DispatchQueue.main.async {
                self.polling = false
                self.set(status)
            }
        }
    }

    private func set(_ new: Status?) {
        guard new != status else { return }
        // Only a login in the browser fails without an answer to a request.
        let failure = ["browser", "connecting"].contains(status?.state) && new?.state == "disconnected" ? new?.notice : nil
        status = new
        if let failure { DispatchQueue.main.async { self.report(failure) } }
    }

    private func perform(_ request: Request, completion: @escaping (ServiceError?) -> Void) {
        performForResponse(request) { completion($0.error) }
    }

    private func performForResponse(_ request: Request, completion: @escaping (Response) -> Void) {
        busy = true
        DispatchQueue.global().async {
            let result = Result { try Service.call(request) }
            DispatchQueue.main.async {
                self.busy = false
                switch result {
                case .success(let response):
                    self.set(response.status)
                    completion(response)
                case .failure:
                    completion(Response(error: .notRunning))
                }
            }
        }
    }

    private func report(_ error: ServiceError?) {
        if let error { show(errorText(error), style: .warning) }
    }

    private func show(_ text: String, style: NSAlert.Style) {
        let alert = NSAlert()
        alert.messageText = appTitle
        alert.informativeText = text
        alert.alertStyle = style
        NSApp.activate(ignoringOtherApps: true)
        alert.runModal()
    }

    /// Connects, disconnects, or logs in again.
    func toggle(_ name: String) {
        guard !busy, let status else { return }
        if status.active == name && status.state != "login_required" {
            disconnect()
        } else if needsNoLogin(name) {
            perform(Request(command: "connect", name: name), completion: report)
        } else {
            logIn(name)
        }
    }

    /// Whether the profile is for a common WireGuard server.
    func needsNoLogin(_ name: String) -> Bool { status?.wireguard?.contains(name) == true }

    func disconnect() {
        perform(Request(command: "disconnect"), completion: report)
    }

    private func logIn(_ name: String, problem: String? = nil) {
        let hint = tr("Enter the code from your authenticator app, or use your passkey in the browser.",
                      "Gib den Code aus deiner Authenticator-App ein, oder verwende deinen Passkey im Browser.")
        guard let answer = askCode(tr("Connect to \(name)", "Mit \(name) verbinden"), hint: problem ?? hint,
                                   action: tr("Connect", "Verbinden"), offerPasskey: true) else { return }
        guard case .code(let code) = answer else {
            perform(Request(command: "passkey", name: name)) { error in
                self.report(error)
                if error == nil, let url = self.status?.loginURL.flatMap(URL.init) { NSWorkspace.shared.open(url) }
            }
            return
        }
        perform(Request(command: "connect", name: name, code: code)) { error in
            if let error, ["wrong_code", "code_reused"].contains(error.code) {
                self.logIn(name, problem: errorText(error))
            } else {
                self.report(error)
            }
        }
    }

    /// Adds a passkey for the connected profile.
    func addPasskey() { addPasskey(problem: nil) }

    private func addPasskey(problem: String?) {
        let hint = tr("Confirm with a new code from your authenticator app. The browser then sets up the passkey.",
                      "Bestätige mit einem neuen Code aus deiner Authenticator-App. Danach richtet der Browser den Passkey ein.")
        guard case .code(let code)? = askCode(tr("Add a passkey", "Passkey einrichten"), hint: problem ?? hint,
                                              action: tr("Continue", "Weiter"), offerPasskey: false) else { return }
        performForResponse(Request(command: "register", code: code)) { response in
            if let error = response.error, ["wrong_code", "code_reused"].contains(error.code) {
                self.addPasskey(problem: errorText(error))
            } else {
                self.report(response.error)
                if response.error == nil, let url = response.url.flatMap(URL.init) { NSWorkspace.shared.open(url) }
            }
        }
    }

    private enum Answer {
        case code(String)
        case passkey
    }

    private func askCode(_ title: String, hint: String, action: String, offerPasskey: Bool) -> Answer? {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = hint
        let confirm = alert.addButton(withTitle: action)
        alert.addButton(withTitle: tr("Cancel", "Abbrechen"))
        if offerPasskey { alert.addButton(withTitle: tr("Use Passkey", "Passkey verwenden")) }
        confirm.isEnabled = false
        let field = CodeField(frame: NSRect(x: 0, y: 0, width: 236, height: 40))
        field.onChange = { confirm.isEnabled = $0.count == 6 }
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        NSApp.activate(ignoringOtherApps: true)
        switch alert.runModal() {
        case .alertFirstButtonReturn where field.code.count == 6: return .code(field.code)
        case .alertThirdButtonReturn: return .passkey
        default: return nil
        }
    }

    func importProfile() {
        let panel = NSOpenPanel()
        panel.message = tr("Choose a DualGuard profile (.dualguard) or a WireGuard configuration (.conf).",
                           "Wähle ein DualGuard-Profil (.dualguard) oder eine WireGuard-Konfiguration (.conf).")
        NSApp.activate(ignoringOtherApps: true)
        if panel.runModal() == .OK, let url = panel.url { importProfile(url) }
    }

    func importProfile(_ url: URL) {
        guard let text = try? String(contentsOf: url, encoding: .utf8) else {
            report(ServiceError(code: "other", message: tr("The file cannot be read.", "Die Datei ist nicht lesbar.")))
            return
        }
        performForResponse(Request(command: "import", profile: text, file: url.lastPathComponent)) { response in
            self.report(response.error)
            if response.error == nil, let ignored = response.ignored, !ignored.isEmpty {
                let names = ignored.joined(separator: ", ")
                self.show(tr("These settings from the file are ignored: \(names). DualGuard runs no commands from profiles.",
                             "Diese Einstellungen aus der Datei werden ignoriert: \(names). DualGuard führt keine Befehle aus Profilen aus."),
                          style: .informational)
            }
        }
    }

    /// Fetches the text of a profile without its secrets.
    func load(_ name: String, completion: @escaping (String) -> Void) {
        DispatchQueue.global().async {
            let response = try? Service.call(Request(command: "profile", name: name))
            DispatchQueue.main.async {
                if let text = response?.profile {
                    completion(text)
                } else {
                    self.report(response?.error ?? .notRunning)
                }
            }
        }
    }

    /// Replaces a profile. The completion gets the problem, if there is one.
    func save(_ name: String, text: String, completion: @escaping (String?) -> Void) {
        perform(Request(command: "edit", name: name, profile: text)) { completion($0.map(errorText)) }
    }

    func remove(_ name: String) {
        let alert = NSAlert()
        alert.messageText = tr("Remove the profile “\(name)”?", "Profil „\(name)“ entfernen?")
        alert.informativeText = tr("You need its file to add it again.",
                                   "Zum erneuten Hinzufügen brauchst du die Datei des Profils.")
        alert.addButton(withTitle: tr("Remove", "Entfernen"))
        alert.addButton(withTitle: tr("Cancel", "Abbrechen"))
        if alert.runModal() == .alertFirstButtonReturn {
            perform(Request(command: "remove", name: name), completion: report)
        }
    }
}
