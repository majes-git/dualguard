import AppKit
import Combine
import LocalAuthentication
import UniformTypeIdentifiers

/// The state of the service and everything the user can do with it. Used on
/// the main thread only.
final class Model: ObservableObject {
    @Published private(set) var status: Status?
    @Published private(set) var busy = false
    /// Whether the user can set up Touch ID for the connected profile.
    @Published private(set) var canAddTouchID = false

    /// The last steps of the connections.
    @Published private(set) var log: [LogEntry] = []
    private var seen: Int64 = 0 // the last one from the service, also after clearLog

    private var timer: Timer?
    private var polling = false
    /// The last login that was due, see ipc.OnDemand.
    private var asked: Int64 = 0

    func start() {
        poll()
        let timer = Timer(timeInterval: 1, repeats: true) { [weak self] _ in self?.poll() }
        RunLoop.main.add(timer, forMode: .common) // also while the menu is open
        self.timer = timer
    }

    private func poll() {
        guard !polling else { return }
        polling = true
        let seen = self.seen
        DispatchQueue.global().async {
            let status = (try? Service.call(Request(command: "status")))?.status
            let new = status?.lastLog ?? 0 > seen ? (try? Service.call(Request(command: "log", after: seen)))?.log ?? [] : []
            let touchID = status?.biometrics?.contains(TouchID.kind) == true && TouchID.isAvailable
            DispatchQueue.main.async {
                self.polling = false
                if let last = new.last {
                    self.log = Array((self.log + new).suffix(500))
                    self.seen = last.id
                }
                let canAdd = touchID && status?.active.map(self.touchIDProfiles.contains) == false
                if canAdd != self.canAddTouchID { self.canAddTouchID = canAdd }
                self.set(status)
                self.logInOnDemand()
            }
        }
    }

    /// Empties the window only. The service keeps its log file.
    func clearLog() { log = [] }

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

    /// The profiles that log in with Touch ID, as far as this Mac knows. The
    /// server decides, this only hides the button that sets it up.
    private var touchIDProfiles: [String] {
        get { UserDefaults.standard.stringArray(forKey: "touchIDProfiles") ?? [] }
        set { UserDefaults.standard.set(newValue, forKey: "touchIDProfiles") }
    }

    private func setTouchID(_ name: String, works: Bool) {
        touchIDProfiles = touchIDProfiles.filter { $0 != name } + (works ? [name] : [])
    }

    /// Asks for the finger if the server knows the key of this Mac, otherwise or
    /// if that fails for the security key, the code or the passkey.
    private func logIn(_ name: String) {
        guard TouchID.isAvailable, let key = TouchID.publicKey() else { return logInWithoutTouchID(name) }
        performForResponse(Request(command: "biometric", name: name, key: key)) { response in
            if response.error?.code == "no_biometric" {
                self.setTouchID(name, works: false)
                self.logInWithoutTouchID(name)
            } else if let message = response.message, response.error == nil {
                self.sign(message, name)
            } else {
                self.report(response.error)
            }
        }
    }

    private func sign(_ message: Data, _ name: String) {
        busy = true
        NSApp.activate(ignoringOtherApps: true)
        DispatchQueue.global().async {
            let result = Result { try TouchID.sign(message, reason: tr("connect to \(name)", "die Verbindung mit \(name) herstellen")) }
            DispatchQueue.main.async {
                self.busy = false
                switch result {
                case .success(let signature):
                    self.setTouchID(name, works: true)
                    self.perform(Request(command: "connect", name: name, signature: signature)) { error in
                        if error?.code == "no_biometric" { self.logInWithoutTouchID(name) } else { self.report(error) }
                    }
                case .failure(let error):
                    NSLog("Touch ID: \(error)")
                    // After a change of the fingerprints every profile needs a new key.
                    if !isCancelled(error) { self.touchIDProfiles = [] }
                    self.logInWithoutTouchID(name)
                }
            }
        }
    }

    /// The profiles whose last login without a code was one with a security key.
    /// For them the app asks for it without a click.
    private var securityKeyProfiles: [String] {
        get { UserDefaults.standard.stringArray(forKey: "securityKeyProfiles") ?? [] }
        set { UserDefaults.standard.set(newValue, forKey: "securityKeyProfiles") }
    }

    private func setSecurityKey(_ name: String, works: Bool) {
        securityKeyProfiles = securityKeyProfiles.filter { $0 != name } + (works ? [name] : [])
    }

    /// Whether the user can set up a security key for the connected profile, also a
    /// second one.
    var canAddSecurityKey: Bool { status?.biometrics?.contains(SecurityKey.kind) == true }

    private func logInWithoutTouchID(_ name: String) {
        if securityKeyProfiles.contains(name) { logInWithSecurityKey(name, chosen: false) } else { askAndLogIn(name) }
    }

    /// Looks for a security key without waiting for a touch.
    private func findSecurityKey(completion: @escaping (SecurityKey.Response) -> Void) {
        busy = true
        DispatchQueue.global().async {
            let found = SecurityKey().run(.init(action: "find"))
            DispatchQueue.main.async {
                self.busy = false
                completion(found)
            }
        }
    }

    /// Asks for the PIN until it is right, and for the touch.
    private func useSecurityKey(_ title: String, _ request: SecurityKey.Request, needsPIN: Bool) -> SecurityKey.Response? {
        var request = request
        var problem: String?
        while true {
            if needsPIN {
                guard let pin = askPIN(title, problem: problem) else { return nil }
                request.pin = pin
            }
            guard let response = waitForSecurityKey(title, request) else { return nil }
            guard needsPIN, response.wrongPIN == true, let error = response.error else { return response }
            problem = errorText(ServiceError(code: "other", message: error))
        }
    }

    /// If the user has not chosen the security key, its absence is no error.
    private func logInWithSecurityKey(_ name: String, chosen: Bool) {
        func fail(_ text: String) { askAndLogIn(name, problem: chosen ? text : nil) }
        findSecurityKey { found in
            if let error = found.error { return fail(errorText(ServiceError(code: "other", message: error))) }
            self.performForResponse(Request(command: "biometric", name: name)) { response in
                if let error = response.error {
                    guard error.code == "no_security_key" else { return self.report(error) }
                    self.setSecurityKey(name, works: false)
                    return fail(errorText(error))
                }
                let request = SecurityKey.Request(action: "login", message: response.message, credentials: response.credentials)
                guard let signed = self.useSecurityKey(tr("Connect to \(name)", "Mit \(name) verbinden"), request, needsPIN: found.needsPIN == true) else {
                    return self.askAndLogIn(name)
                }
                if let error = signed.error {
                    return self.askAndLogIn(name, problem: errorText(ServiceError(code: "other", message: error)))
                }
                self.perform(Request(command: "connect", name: name, signature: signed.signature, credential: signed.credential, authData: signed.authData)) { error in
                    if error == nil { self.setSecurityKey(name, works: true) }
                    if let error, error.code == "no_security_key" {
                        self.askAndLogIn(name, problem: errorText(error))
                    } else {
                        self.report(error)
                    }
                }
            }
        }
    }

    /// Lets a security key log in to the connected profile, at any computer.
    func addSecurityKey() {
        guard let name = status?.active else { return }
        findSecurityKey { found in
            if let error = found.error { return self.report(ServiceError(code: "other", message: error)) }
            self.performForResponse(Request(command: "security_keys")) { response in
                if let error = response.error { return self.report(error) }
                let request = SecurityKey.Request(action: "create", profile: name, credentials: response.credentials)
                guard let created = self.useSecurityKey(tr("Set up a security key", "Sicherheitsschlüssel einrichten"), request, needsPIN: found.needsPIN == true)
                else { return }
                if let error = created.error { return self.report(ServiceError(code: "other", message: error)) }
                self.registerSecurityKey(name, created, problem: nil)
            }
        }
    }

    private func registerSecurityKey(_ name: String, _ created: SecurityKey.Response, problem: String?) {
        let hint = tr("Confirm with a new code from your authenticator app.", "Bestätige mit einem neuen Code aus deiner Authenticator-App.")
        guard case .code(let code)? = askCode(tr("Set up a security key", "Sicherheitsschlüssel einrichten"), hint: problem ?? hint,
                                              action: tr("Continue", "Weiter")) else { return }
        let request = Request(command: "register_biometric", code: code, key: created.key, keyKind: SecurityKey.kind,
                              device: Host.current().localizedName, credential: created.credential)
        perform(request) { error in
            if let error, ["wrong_code", "code_reused"].contains(error.code) {
                self.registerSecurityKey(name, created, problem: errorText(error))
            } else if let error {
                self.report(error)
            } else {
                self.setSecurityKey(name, works: true)
                self.show(tr("The security key is set up. It also works for this profile on other computers.",
                             "Der Sicherheitsschlüssel ist eingerichtet. Er funktioniert für dieses Profil auch an anderen Computern."), style: .informational)
            }
        }
    }

    /// Asks for a login that is due, once and not in front of another question.
    private func logInOnDemand() {
        guard let status, let due = status.onDemand?.due, due > asked, let name = status.onDemand?.profile,
              !busy, NSApp.modalWindow == nil, !needsNoLogin(name) else { return }
        asked = due
        logIn(name)
    }

    func setOnDemand(_ name: String, _ choice: OnDemandChoice) {
        perform(Request(command: "on_demand", name: name, allow: choice != .off, mode: choice == .selected ? "selected" : nil), completion: report)
    }

    /// Adds the current network to the trusted or the selected ones, or removes it.
    func setListed(_ network: Network, _ listed: Bool, selected: Bool) {
        var name: String?
        if listed {
            // The name of the WLAN would need access to the location.
            guard let text = askNetworkName(network, selected: selected) else { return }
            name = text
        }
        perform(Request(command: "trust", name: name, allow: listed, network: network.id, mode: selected ? "selected" : nil), completion: report)
    }

    private func askNetworkName(_ network: Network, selected: Bool) -> String? {
        let alert = NSAlert()
        if selected {
            alert.messageText = tr("Connect by itself in this network?", "In diesem Netz selbst verbinden?")
            alert.informativeText = tr("DualGuard recognizes the network by its router (\(network.id)) and will connect by itself there from the next time on. Give it a name.",
                                       "DualGuard erkennt das Netz an seinem Router (\(network.id)) und verbindet sich dort ab dem nächsten Mal von selbst. Gib ihm einen Namen.")
        } else {
            alert.messageText = tr("Trust this network?", "Diesem Netz vertrauen?")
            alert.informativeText = tr("DualGuard recognizes the network by its router (\(network.id)) and will not connect by itself there. Give it a name.",
                                       "DualGuard erkennt das Netz an seinem Router (\(network.id)) und verbindet sich dort nicht von selbst. Gib ihm einen Namen.")
        }
        alert.addButton(withTitle: selected ? tr("Add", "Hinzufügen") : tr("Trust", "Vertrauen"))
        alert.addButton(withTitle: tr("Cancel", "Abbrechen"))
        let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        field.placeholderString = selected ? "Hotel" : tr("Office", "Büro")
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        NSApp.activate(ignoringOtherApps: true)
        return alert.runModal() == .alertFirstButtonReturn ? field.stringValue : nil
    }

    /// Whether the profile is for a common WireGuard server.
    func needsNoLogin(_ name: String) -> Bool { status?.wireguard?.contains(name) == true }

    func disconnect() {
        perform(Request(command: "disconnect"), completion: report)
    }

    private func askAndLogIn(_ name: String, problem: String? = nil) {
        let hint = tr("Enter the code from your authenticator app. You can also use your passkey in the browser, or a security key like a YubiKey.",
                      "Gib den Code aus deiner Authenticator-App ein. Du kannst auch deinen Passkey im Browser oder einen Sicherheitsschlüssel wie einen YubiKey verwenden.")
        guard let answer = askCode(tr("Connect to \(name)", "Mit \(name) verbinden"), hint: problem ?? hint,
                                   action: tr("Connect", "Verbinden"), others: [.passkey, .securityKey]) else { return }
        if case .securityKey = answer { return logInWithSecurityKey(name, chosen: true) }
        guard case .code(let code) = answer else {
            perform(Request(command: "passkey", name: name)) { error in
                self.report(error)
                if error == nil, let url = self.status?.loginURL.flatMap(URL.init) { NSWorkspace.shared.open(url) }
            }
            return
        }
        perform(Request(command: "connect", name: name, code: code)) { error in
            if let error, ["wrong_code", "code_reused"].contains(error.code) {
                self.askAndLogIn(name, problem: errorText(error))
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
                                              action: tr("Continue", "Weiter")) else { return }
        performForResponse(Request(command: "register", code: code)) { response in
            if let error = response.error, ["wrong_code", "code_reused"].contains(error.code) {
                self.addPasskey(problem: errorText(error))
            } else {
                self.report(response.error)
                if response.error == nil, let url = response.url.flatMap(URL.init) { NSWorkspace.shared.open(url) }
            }
        }
    }

    /// Lets this Mac log in to the connected profile with Touch ID.
    func addTouchID() { addTouchID(problem: nil) }

    private func addTouchID(problem: String?) {
        guard let name = status?.active else { return }
        let hint = tr("Confirm with a new code from your authenticator app. From then on, Touch ID replaces the code on this Mac.",
                      "Bestätige mit einem neuen Code aus deiner Authenticator-App. Danach ersetzt Touch ID auf diesem Mac den Code.")
        guard case .code(let code)? = askCode(tr("Set up Touch ID", "Touch ID einrichten"), hint: problem ?? hint,
                                              action: tr("Continue", "Weiter")) else { return }
        let key: Data
        do {
            // The key also serves other profiles, unless it does not work anymore.
            if !touchIDProfiles.isEmpty, let old = TouchID.publicKey() { key = old } else { key = try TouchID.create() }
        } catch {
            report(ServiceError(code: "other", message: error.localizedDescription))
            return
        }
        let request = Request(command: "register_biometric", code: code, key: key, keyKind: TouchID.kind, device: Host.current().localizedName)
        perform(request) { error in
            if let error, ["wrong_code", "code_reused"].contains(error.code) {
                self.addTouchID(problem: errorText(error))
            } else if let error {
                self.report(error)
            } else {
                self.setTouchID(name, works: true)
                self.canAddTouchID = false
                self.show(tr("Touch ID is set up. The next time you connect, your finger is enough.",
                             "Touch ID ist eingerichtet. Beim nächsten Verbinden genügt dein Finger."), style: .informational)
            }
        }
    }

    /// Removes Touch ID, Windows Hello and the security keys of the connected profile
    /// from the server. Like a login, it asks for the finger or the security key
    /// first if this Mac uses them, and otherwise for the code.
    func resetTwoFactor() {
        guard !busy, let name = status?.active, let keys = status?.keys, !keys.isEmpty else { return }
        let names = keys.map { kind -> String in
            switch kind {
            case TouchID.kind: return "Touch ID"
            case "windows_hello": return "Windows Hello"
            case SecurityKey.kind: return tr("security keys", "Sicherheitsschlüssel")
            default: return kind
            }
        }.joined(separator: ", ")
        let alert = NSAlert()
        alert.messageText = tr("Reset the two-factor login of “\(name)”?", "2FA von „\(name)“ zurücksetzen?")
        alert.informativeText = tr("This removes from the server: \(names).\nIt also applies to your other computers. After that, you connect with the code from your authenticator app. Passkeys stay.",
                                   "Das entfernt vom Server: \(names).\nDas gilt auch für deine anderen Computer. Danach verbindest du dich mit dem Code aus deiner Authenticator-App. Passkeys bleiben erhalten.")
        alert.addButton(withTitle: tr("Reset", "Zurücksetzen"))
        alert.addButton(withTitle: tr("Cancel", "Abbrechen"))
        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        if keys.contains(TouchID.kind), touchIDProfiles.contains(name), TouchID.isAvailable, let key = TouchID.publicKey() {
            resetWithTouchID(name, key)
        } else if keys.contains(SecurityKey.kind), securityKeyProfiles.contains(name) {
            resetWithSecurityKey(name)
        } else {
            askAndReset(name)
        }
    }

    private func resetWithTouchID(_ name: String, _ key: Data) {
        performForResponse(Request(command: "start_reset", key: key)) { response in
            if let error = response.error {
                return error.code == "no_biometric" ? self.askAndReset(name) : self.report(error)
            }
            guard let message = response.message else { return self.askAndReset(name) }
            self.busy = true
            DispatchQueue.global().async {
                let signature = try? TouchID.sign(message, reason: tr("reset the two-factor login of \(name)", "2FA von \(name) zurücksetzen"))
                DispatchQueue.main.async {
                    self.busy = false
                    guard let signature else { return self.askAndReset(name) }
                    self.sendReset(name, Request(command: "reset", signature: signature))
                }
            }
        }
    }

    private func resetWithSecurityKey(_ name: String) {
        func fail(_ message: String) { askAndReset(name, problem: errorText(ServiceError(code: "other", message: message))) }
        findSecurityKey { found in
            if let error = found.error { return fail(error) }
            self.performForResponse(Request(command: "start_reset")) { response in
                if let error = response.error {
                    return error.code == "no_security_key" ? self.askAndReset(name, problem: errorText(error)) : self.report(error)
                }
                let request = SecurityKey.Request(action: "login", message: response.message, credentials: response.credentials)
                guard let signed = self.useSecurityKey(tr("Reset 2FA", "2FA zurücksetzen"), request, needsPIN: found.needsPIN == true) else {
                    return self.askAndReset(name)
                }
                if let error = signed.error { return fail(error) }
                self.sendReset(name, Request(command: "reset", signature: signed.signature, credential: signed.credential, authData: signed.authData))
            }
        }
    }

    private func askAndReset(_ name: String, problem: String? = nil) {
        let hint = tr("Confirm with a new code from your authenticator app.", "Bestätige mit einem neuen Code aus deiner Authenticator-App.")
        let others: [Answer] = status?.keys?.contains(SecurityKey.kind) == true ? [.securityKey] : []
        switch askCode(tr("Reset 2FA", "2FA zurücksetzen"), hint: problem ?? hint, action: tr("Reset", "Zurücksetzen"), others: others) {
        case .code(let code)?: sendReset(name, Request(command: "reset", code: code))
        case .securityKey?: resetWithSecurityKey(name)
        default: break
        }
    }

    private func sendReset(_ name: String, _ request: Request) {
        perform(request) { error in
            if let error, ["wrong_code", "code_reused", "no_biometric", "no_security_key"].contains(error.code) {
                self.askAndReset(name, problem: errorText(error))
            } else if let error {
                self.report(error)
            } else {
                self.setTouchID(name, works: false)
                self.setSecurityKey(name, works: false)
                self.show(tr("The two-factor login is reset. The next time, connect with the code from your authenticator app.",
                             "2FA ist zurückgesetzt. Verbinde dich beim nächsten Mal mit dem Code aus deiner Authenticator-App."), style: .informational)
            }
        }
    }

    private enum Answer {
        case code(String)
        case passkey
        case securityKey
    }

    /// The others are the ways that the user can choose instead of the code.
    private func askCode(_ title: String, hint: String, action: String, others: [Answer] = []) -> Answer? {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = hint
        let confirm = alert.addButton(withTitle: action)
        alert.addButton(withTitle: tr("Cancel", "Abbrechen"))
        for other in others {
            if case .passkey = other {
                alert.addButton(withTitle: tr("Use Passkey", "Passkey verwenden"))
            } else {
                alert.addButton(withTitle: tr("Use Security Key", "Sicherheitsschlüssel verwenden"))
            }
        }
        confirm.isEnabled = false
        let field = CodeField(frame: NSRect(x: 0, y: 0, width: 236, height: 40))
        field.onChange = { confirm.isEnabled = $0.count == 6 }
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        NSApp.activate(ignoringOtherApps: true)
        let answer = alert.runModal()
        if answer == .alertFirstButtonReturn { return field.code.count == 6 ? .code(field.code) : nil }
        let other = answer.rawValue - NSApplication.ModalResponse.alertThirdButtonReturn.rawValue
        return others.indices.contains(other) ? others[other] : nil
    }

    func importProfile() {
        let panel = NSOpenPanel()
        panel.message = tr("Choose a DualGuard profile (.dualguard), a WireGuard configuration (.conf) or an export (.zip).",
                           "Wähle ein DualGuard-Profil (.dualguard), eine WireGuard-Konfiguration (.conf) oder einen Export (.zip).")
        NSApp.activate(ignoringOtherApps: true)
        if panel.runModal() == .OK, let url = panel.url { importProfile(url) }
    }

    private let unreadable = ServiceError(code: "other", message: tr("The file cannot be read.", "Die Datei ist nicht lesbar."))

    /// Saves all profiles in a ZIP file with a password.
    func exportProfiles() {
        let title = tr("Export profiles", "Profile exportieren")
        let hint = tr("The ZIP file will contain all profiles with their secret keys. Choose a password for it.",
                      "Die ZIP-Datei enthält alle Profile mit ihren geheimen Schlüsseln. Wähle ein Passwort dafür.")
        guard let password = askArchivePassword(title, hint: hint, isNew: true) else { return }
        let day = DateFormatter()
        day.locale = Locale(identifier: "en_US_POSIX")
        day.dateFormat = "yyyy-MM-dd"
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "dualguard-\(day.string(from: Date())).zip"
        panel.allowedContentTypes = [.zip]
        NSApp.activate(ignoringOtherApps: true)
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let ticket = newTicket()
        do {
            guard try allowExport(ticket) else { return }
        } catch {
            report(error as? ServiceError)
            return
        }
        performForResponse(Request(command: "export", key: ticket, password: password)) { response in
            guard let archive = response.archive, response.error == nil else { return self.report(response.error ?? .notRunning) }
            do {
                try archive.write(to: url, options: .atomic)
                try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
            } catch {
                return self.report(ServiceError(code: "other", message: error.localizedDescription))
            }
            self.show(tr("The profiles are exported. DualGuard and apps like Keka or 7-Zip can open the file, the Finder may not be able to.",
                         "Die Profile sind exportiert. DualGuard und Apps wie Keka oder 7-Zip können die Datei öffnen, der Finder möglicherweise nicht."),
                      style: .informational)
        }
    }

    /// Asks for the password until it is right or the user gives up.
    private func importArchive(_ data: Data, password: String?) {
        guard data.count <= 90 << 10 else {
            return report(ServiceError(code: "other", message: tr("The ZIP file is too large.", "Die ZIP-Datei ist zu groß.")))
        }
        performForResponse(Request(command: "import_archive", password: password, archive: data)) { response in
            if let error = response.error, error.code == "password" {
                let hint = password == nil ? tr("Enter the password of the ZIP file.", "Gib das Passwort der ZIP-Datei ein.") : errorText(error)
                if let next = askArchivePassword(tr("Import profiles", "Profile importieren"), hint: hint, isNew: false) {
                    self.importArchive(data, password: next)
                }
                return
            }
            if let error = response.error { return self.report(error) }
            let names = response.names ?? []
            var text = tr("Imported profiles: \(names.count)", "Importierte Profile: \(names.count)")
            if !names.isEmpty { text += " (" + names.joined(separator: ", ") + ")" }
            if let skipped = response.skipped, skipped > 0 { text += "\n" + tr("Already there: \(skipped)", "Schon vorhanden: \(skipped)") }
            if let ignored = response.ignored, !ignored.isEmpty {
                text += "\n" + tr("These settings are ignored: ", "Diese Einstellungen werden ignoriert: ") + ignored.joined(separator: ", ")
            }
            self.show(text, style: .informational)
        }
    }

    func importProfile(_ url: URL) {
        if url.pathExtension.lowercased() == "zip" {
            guard let data = try? Data(contentsOf: url) else { return report(unreadable) }
            return importArchive(data, password: nil)
        }
        guard let text = try? String(contentsOf: url, encoding: .utf8) else {
            report(unreadable)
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

/// Whether the user, and not the key, is the reason for a failed signature.
private func isCancelled(_ error: Error) -> Bool {
    var next: NSError? = error as NSError
    while let error = next {
        if error.domain == LAError.errorDomain { return true }
        next = error.userInfo[NSUnderlyingErrorKey] as? NSError
    }
    return false
}
