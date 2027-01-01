import SwiftUI

struct ProfilesView: View {
    @ObservedObject var model: Model
    @State private var selection: String?
    @State private var edited: EditedProfile?
    @AppStorage("showLog") private var showLog = false

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 0) {
                VStack(spacing: 0) {
                    List(model.status?.profiles ?? [], id: \.self, selection: $selection) { name in
                        HStack {
                            Circle().fill(color(name)).frame(width: 9, height: 9)
                            Text(name)
                        }
                    }
                    Divider()
                    HStack {
                        Button(action: { model.importProfile() }) { Image(systemName: "plus") }
                            .help(tr("Import profile", "Profil importieren"))
                        Button(action: { selected.map(model.remove) }) { Image(systemName: "minus") }
                            .help(tr("Remove profile", "Profil entfernen"))
                            .disabled(selected == nil)
                        Spacer()
                        Button(action: { model.exportProfiles() }) { Image(systemName: "square.and.arrow.up") }
                            .help(tr("Export all profiles", "Alle Profile exportieren"))
                            .disabled(model.status?.profiles.isEmpty != false)
                    }
                    .buttonStyle(.borderless)
                    .padding(8)
                    .disabled(model.busy || model.status == nil)
                }
                .frame(width: 190)
                Divider()
                detail.padding(20).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            }
            .frame(minHeight: 340)
            Divider()
            LogView(model: model, visible: $showLog)
        }
        .frame(minWidth: 780)
        .sheet(item: $edited) { EditorView(model: model, profile: $0) }
        .onAppear(perform: selectFirst)
        .onChange(of: model.status?.profiles) { _ in selectFirst() }
    }

    private var selected: String? {
        selection.flatMap { model.status?.profiles.contains($0) == true ? $0 : nil }
    }

    private func selectFirst() {
        if selected == nil { selection = model.status?.active ?? model.status?.profiles.first }
    }

    private func color(_ name: String) -> Color {
        guard let status = model.status, status.active == name else { return .secondary.opacity(0.4) }
        return status.state == "connected" ? .green : .orange
    }

    @ViewBuilder private var detail: some View {
        if model.status == nil {
            Text(errorText(.notRunning)).foregroundColor(.secondary)
        } else if let name = selected {
            let active = model.status?.active == name ? model.status : nil
            VStack(alignment: .leading, spacing: 12) {
                Text(name).font(.title2).bold()
                HStack {
                    Circle().fill(color(name)).frame(width: 11, height: 11)
                    Text(activityText(active))
                }
                if let notice = active?.notice {
                    Text(errorText(notice)).foregroundColor(.orange).fixedSize(horizontal: false, vertical: true)
                }
                ScrollView {
                    TimelineView(.periodic(from: .now, by: 1)) { _ in // for the age of the handshake
                        fields(name, active).frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                onDemand(name).disabled(model.busy)
                HStack {
                    Button(tr("Edit…", "Bearbeiten…")) {
                        model.load(name) { edited = EditedProfile(name: name, text: $0) }
                    }
                    if active != nil && (active?.register == true || model.canAddTouchID || model.canAddSecurityKey) {
                        Menu(tr("Set Up Two-Factor Login", "2FA einrichten")) {
                            if active?.register == true {
                                Button("Passkey…") { model.addPasskey() }
                            }
                            if model.canAddTouchID {
                                Button("Touch ID…") { model.addTouchID() }
                            }
                            if model.canAddSecurityKey {
                                Button(tr("Security Key…", "Sicherheitsschlüssel…")) { model.addSecurityKey() }
                            }
                        }
                        .fixedSize()
                    }
                    if active?.keys?.isEmpty == false {
                        Button(tr("Reset 2FA…", "2FA zurücksetzen…")) { model.resetTwoFactor() }.fixedSize()
                    }
                    Spacer()
                    if active?.state == "login_required" {
                        Button(tr("Disconnect", "Trennen")) { model.disconnect() }
                    }
                    Button(action: { model.toggle(name) }) { Text(buttonText(name, active)).frame(minWidth: 110) }
                        .keyboardShortcut(.defaultAction)
                }
                .disabled(model.busy || model.status?.state == "connecting")
            }
        } else {
            VStack(alignment: .leading, spacing: 12) {
                Text(tr("Import a profile (.dgconf, .conf or .zip).", "Importiere ein Profil (.dgconf, .conf oder .zip)."))
                Button(tr("Import profile…", "Profil importieren…")) { model.importProfile() }
            }
        }
    }

    @ViewBuilder private func onDemand(_ name: String) -> some View {
        let state = model.status?.onDemand
        let choice: OnDemandChoice = state?.profile != name ? .off : state?.mode == "selected" ? .selected : .foreign
        VStack(alignment: .leading, spacing: 6) {
            Picker(tr("Connect by itself:", "Selbst verbinden (On-Demand):"),
                   selection: Binding(get: { choice }, set: { model.setOnDemand(name, $0) })) {
                Text(tr("Off", "Aus")).tag(OnDemandChoice.off)
                Text(tr("In other networks", "In fremden Netzen")).tag(OnDemandChoice.foreign)
                Text(tr("Only in selected networks", "Nur in ausgewählten Netzen")).tag(OnDemandChoice.selected)
            }
            .fixedSize()
            .help(tr("Starts with the next network. If the profile needs a second factor, DualGuard asks for it, and until then the traffic does not go through the VPN.",
                     "Gilt ab dem nächsten Netz. Braucht das Profil einen zweiten Faktor, fragt DualGuard danach, und bis dahin geht der Verkehr am VPN vorbei."))
            if choice != .off, state?.known == true, let network = state?.network {
                Toggle(choice == .selected ? tr("Connect in the current network (\(network.name))", "Im aktuellen Netz verbinden (\(network.name))")
                                           : tr("Trust the current network (\(network.name))", "Dem aktuellen Netz vertrauen (\(network.name))"),
                       isOn: Binding(get: { (choice == .selected ? state?.selected : state?.trusted) == true },
                                     set: { model.setListed(network, $0, selected: choice == .selected) }))
            }
        }
    }

    private func buttonText(_ name: String, _ active: Status?) -> String {
        switch active?.state {
        case "connected", "interrupted": return tr("Disconnect", "Trennen")
        case "browser": return tr("Cancel", "Abbrechen")
        case "login_required": return tr("Log in again…", "Neu anmelden…")
        default: return model.needsNoLogin(name) ? tr("Connect", "Verbinden") : tr("Connect…", "Verbinden…")
        }
    }

    private func activityText(_ active: Status?) -> String {
        guard let active, active.state != "disconnected" else { return tr("Inactive", "Inaktiv") }
        return active.state == "connected" ? tr("Active", "Aktiv") : stateText(active)
    }

    private func fields(_ name: String, _ active: Status?) -> some View {
        let details = model.status?.details?.first { $0.name == name }
        var rows: [(String, String)] = []
        func add(_ title: String, _ value: String?) {
            if let value, !value.isEmpty { rows.append((title, value)) }
        }
        add("Public Key", details?.publicKey)
        add("Endpoint", active?.server ?? details?.endpoint)
        add(tr("Server Key", "Server-Key"), details?.serverKeys.joined(separator: "\n"))
        add(tr("Last connected", "Zuletzt verbunden"), details?.connected.map(dateText) ?? tr("never", "nie"))
        if details?.connected != nil {
            // Without a time, the service was not there to see the end.
            add(tr("Last disconnected", "Zuletzt getrennt"), details?.disconnected.map(dateText) ?? (active == nil ? tr("unknown", "unbekannt") : nil))
        }
        if let s = active, s.server != nil {
            let bytes = ByteCountFormatter()
            bytes.countStyle = .binary
            add(tr("Last handshake", "Letzter Handshake"), s.lastHandshake.map(agoText) ?? tr("none yet", "noch keiner"))
            add(tr("Address", "Adresse"), s.addresses?.joined(separator: ", "))
            let only = s.dnsDomains.map { tr(", only for ", ", nur für ") + $0.joined(separator: ", ") } ?? ""
            add(tr("DNS servers", "DNS-Server"), s.dns?.isEmpty == false ? (s.dns ?? []).joined(separator: ", ") + only : tr("those of this Mac", "die dieses Macs"))
            add(tr("Routes", "Netze"), s.routes?.joined(separator: ", "))
            add(tr("Key exchange", "Schlüsseltausch"), s.keyExchange)
            add(tr("Transfer", "Übertragen"), "↓ \(bytes.string(fromByteCount: Int64(clamping: s.rx)))   ↑ \(bytes.string(fromByteCount: Int64(clamping: s.tx)))")
            add(tr("Session ends", "Sitzung endet"), s.expires.map(dateText) ?? tr("never", "nie"))
        }
        return VStack(alignment: .leading, spacing: 6) {
            ForEach(rows, id: \.0) { row in
                HStack(alignment: .top) {
                    Text(row.0).foregroundColor(.secondary).frame(width: 125, alignment: .leading)
                    Text(row.1).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }
}

private func dateText(_ seconds: Int64) -> String {
    DateFormatter.localizedString(from: Date(timeIntervalSince1970: TimeInterval(seconds)), dateStyle: .medium, timeStyle: .medium)
}

private func agoText(_ seconds: Int64) -> String {
    let ago = max(0, Int(Date().timeIntervalSince1970) - Int(seconds))
    let text = ago < 60 ? "\(ago) s" : ago < 3600 ? "\(ago / 60) min \(ago % 60) s" : "\(ago / 3600) h \(ago / 60 % 60) min"
    return tr("\(text) ago", "vor \(text)")
}

struct EditedProfile: Identifiable {
    let id = UUID()
    var name: String
    var text: String
}

struct EditorView: View {
    @ObservedObject var model: Model
    @State var profile: EditedProfile
    @State private var problem: String?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(tr("Edit profile “\(profile.name)”", "Profil „\(profile.name)“ bearbeiten")).font(.headline)
            TextEditor(text: $profile.text)
                .font(.system(.body, design: .monospaced))
                .disableAutocorrection(true)
                .border(Color.secondary.opacity(0.3))
            Text(problem ?? tr("Changes apply the next time you connect.", "Änderungen gelten ab der nächsten Verbindung."))
                .foregroundColor(problem == nil ? .secondary : .red)
            HStack {
                Spacer()
                Button(tr("Cancel", "Abbrechen")) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(tr("Save", "Speichern")) {
                    model.save(profile.name, text: profile.text) { error in
                        problem = error
                        if error == nil { dismiss() }
                    }
                }
                .keyboardShortcut("s")
                .disabled(model.busy)
            }
        }
        .padding(20)
        .frame(width: 580, height: 380)
    }
}
