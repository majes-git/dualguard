import SwiftUI

struct ProfilesView: View {
    @ObservedObject var model: Model
    @State private var selection: String?
    @State private var edited: EditedProfile?

    var body: some View {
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
                }
                .buttonStyle(.borderless)
                .padding(8)
                .disabled(model.busy || model.status == nil)
            }
            .frame(width: 190)
            Divider()
            detail.padding(20).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
        .frame(minWidth: 600, minHeight: 340)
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
                Text(active.map { stateText($0) } ?? tr("Disconnected", "Getrennt"))
                if let notice = active?.notice {
                    Text(errorText(notice)).foregroundColor(.orange)
                }
                if let active, active.server != nil { fields(active) }
                Spacer()
                HStack { // in their own row, because all buttons do not fit into one
                    if active?.register == true {
                        Button(tr("Add Passkey…", "Passkey einrichten…")) { model.addPasskey() }
                    }
                    if active != nil && model.canAddTouchID {
                        Button(tr("Set Up Touch ID…", "Touch ID einrichten…")) { model.addTouchID() }
                    }
                }
                .disabled(model.busy || model.status?.state == "connecting")
                if active != nil && model.canAddSecurityKey {
                    Button(tr("Set Up Security Key…", "Sicherheitsschlüssel einrichten…")) { model.addSecurityKey() }
                        .disabled(model.busy || model.status?.state == "connecting")
                }
                HStack {
                    Button(tr("Edit…", "Bearbeiten…")) {
                        model.load(name) { edited = EditedProfile(name: name, text: $0) }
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
                Text(tr("Import a profile (.dualguard or .conf).", "Importiere ein Profil (.dualguard oder .conf)."))
                Button(tr("Import profile…", "Profil importieren…")) { model.importProfile() }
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

    private func fields(_ s: Status) -> some View {
        let bytes = ByteCountFormatter()
        bytes.countStyle = .binary
        let ends = s.expires.map { DateFormatter.localizedString(from: Date(timeIntervalSince1970: TimeInterval($0)), dateStyle: .short, timeStyle: .short) }
        let rows: [(String, String)] = [
            ("Server", s.server ?? ""),
            (tr("Address", "Adresse"), (s.addresses ?? []).joined(separator: ", ")),
            (tr("Routes", "Netze"), (s.routes ?? []).joined(separator: ", ")),
            (tr("Key exchange", "Schlüsseltausch"), s.keyExchange ?? ""),
            (tr("Transfer", "Übertragen"), "↓ \(bytes.string(fromByteCount: Int64(clamping: s.rx)))   ↑ \(bytes.string(fromByteCount: Int64(clamping: s.tx)))"),
            (tr("Session ends", "Sitzung endet"), ends ?? tr("never", "nie")),
        ]
        return VStack(alignment: .leading, spacing: 6) {
            ForEach(rows, id: \.0) { row in
                HStack(alignment: .top) {
                    Text(row.0).foregroundColor(.secondary).frame(width: 125, alignment: .leading)
                    Text(row.1).textSelection(.enabled)
                }
            }
        }
    }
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
