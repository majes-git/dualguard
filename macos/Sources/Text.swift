import Foundation

private let german = Locale.preferredLanguages.first?.hasPrefix("de") ?? false

/// The service translates its messages to this language.
let language = german ? "de" : "en"

func tr(_ english: String, _ deutsch: String) -> String { german ? deutsch : english }

let appTitle = "DualGuard"

func stateText(_ status: Status?) -> String {
    switch status?.state {
    case "connected": return tr("Connected", "Verbunden")
    case "connecting": return tr("Connecting…", "Verbindung wird aufgebaut…")
    case "browser": return tr("Waiting for the login in the browser…", "Warte auf die Anmeldung im Browser…")
    case "login_required": return tr("Login required", "Anmeldung erforderlich")
    case "interrupted": return tr("Interrupted", "Unterbrochen")
    case "disconnected": return tr("Disconnected", "Getrennt")
    default: return tr("Service is not running", "Dienst läuft nicht")
    }
}

func errorText(_ error: ServiceError) -> String {
    // The texts below would tell the user to set it up.
    switch error.forbidden == true ? "forbidden" : error.code {
    case "wrong_code":
        return tr("The code is wrong.", "Der Code ist falsch.")
    case "clock":
        return tr("The server refused the code. Its clock differs from the one of this computer. Ask your administrator to check the time on the server.",
                  "Der Server hat den Code abgelehnt. Seine Uhr weicht von der dieses Computers ab. Bitte den Administrator, die Uhrzeit des Servers zu prüfen.")
    case "code_reused":
        return tr("This code was already used. Wait for the next one.",
                  "Dieser Code wurde schon benutzt. Warte auf den nächsten.")
    case "locked":
        let formatter = DateComponentsFormatter()
        formatter.allowedUnits = [.hour, .minute, .second]
        formatter.unitsStyle = .full
        let wait = formatter.string(from: TimeInterval(error.retryAfter ?? 60)) ?? ""
        return tr("Too many wrong codes. Try again in \(wait).", "Zu viele falsche Codes. Neuer Versuch in \(wait) möglich.")
    case "no_passkey":
        return tr("There is no passkey for this profile. Connect with a code to set one up, or ask your administrator.",
                  "Für dieses Profil gibt es keinen Passkey. Verbinde dich mit einem Code, um einen einzurichten, oder frage den Administrator.")
    case "no_biometric":
        return tr("The server does not know Touch ID on this Mac for this profile.", "Der Server kennt Touch ID auf diesem Mac für dieses Profil nicht.")
    case "no_security_key":
        return tr("The server does not know this security key for this profile. Connect with a code to set it up.",
                  "Der Server kennt diesen Sicherheitsschlüssel für dieses Profil nicht. Verbinde dich mit einem Code, um ihn einzurichten.")
    case "no_code":
        return tr("This profile needs a passkey instead of a code.", "Dieses Profil braucht einen Passkey statt eines Codes.")
    case "timeout":
        return tr("The login in the browser took too long.", "Die Anmeldung im Browser hat zu lange gedauert.")
    case "version":
        return tr("Client and server versions do not match.", "Die Versionen von Client und Server passen nicht zusammen.")
    case "no_session":
        return tr("The server has ended the session.", "Der Server hat die Sitzung beendet.")
    case "unreachable":
        return tr("The server does not respond. Check the Internet connection, or ask your administrator whether the profile is still valid.",
                  "Der Server antwortet nicht. Prüfe die Internetverbindung oder frage den Administrator, ob das Profil noch gültig ist.")
    case "expired":
        return tr("The session has expired.", "Die Sitzung ist abgelaufen.")
    case "interrupted":
        return tr("The connection is interrupted.", "Die Verbindung ist unterbrochen.")
    case "not_running":
        return tr("The DualGuard service is not running. Install DualGuard again.",
                  "Der DualGuard-Dienst läuft nicht. Installiere DualGuard neu.")
    default:
        // A message of the service, which are no whole sentences.
        let message = error.message.prefix(1).uppercased() + error.message.dropFirst()
        return message.hasSuffix(".") ? message : message + "."
    }
}
