import AppKit
import Combine
import SwiftUI

private let repository = "https://github.com/majes-git/dualguard"

final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate, NSWindowDelegate {
    private let model = Model()
    private var item: NSStatusItem!
    private var window: NSWindow?
    private var subscription: AnyCancellable?
    private var lastState: String?

    func applicationDidFinishLaunching(_ notification: Notification) {
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        let menu = NSMenu()
        menu.autoenablesItems = false
        menu.delegate = self
        item.menu = menu
        NSApp.mainMenu = mainMenu()
        subscription = model.$status.receive(on: RunLoop.main).sink { [weak self] in self?.update($0) }
        model.start()
        if !CommandLine.arguments.contains("--background") { showWindow() }
    }

    func application(_ application: NSApplication, open urls: [URL]) { urls.forEach(model.importProfile) }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        showWindow()
        return true
    }

    private func update(_ status: Status?) {
        let icon: String
        switch status?.state {
        case "connected": icon = "tray-on"
        case "connecting", "browser", "login_required", "interrupted": icon = "tray-warn"
        default: icon = "tray-off"
        }
        let text = "\(appTitle): \(stateText(status))"
        let image = NSImage(named: icon)
        image?.accessibilityDescription = text
        image?.isTemplate = true
        item.button?.image = image
        item.button?.toolTip = text
        if status?.state == "login_required" && lastState == "connected" { showWindow() }
        lastState = status?.state
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        func add(_ title: String, enabled: Bool = true, action: Selector? = nil) -> NSMenuItem {
            let entry = NSMenuItem(title: title, action: action, keyEquivalent: "")
            entry.target = self
            entry.isEnabled = enabled
            menu.addItem(entry)
            return entry
        }
        let status = model.status
        let free = !model.busy && status != nil && status?.state != "connecting"
        _ = add("Status: \(stateText(status))", enabled: false)
        if let addresses = status?.addresses {
            _ = add(tr("Address: ", "Adresse: ") + addresses.joined(separator: ", "), enabled: false)
        }
        menu.addItem(.separator())
        for name in status?.profiles ?? [] {
            let entry = add(name, enabled: free, action: #selector(toggle(_:)))
            entry.representedObject = name
            if status?.active == name { entry.state = status?.state == "connected" ? .on : .mixed }
        }
        if status?.state == "login_required" {
            _ = add(tr("Disconnect", "Trennen"), enabled: free, action: #selector(disconnect))
        }
        if status?.profiles.isEmpty == false { menu.addItem(.separator()) }
        _ = add(tr("Manage Profiles…", "Profile verwalten…"), action: #selector(showWindow))
        _ = add(tr("Import Profile…", "Profil importieren…"), enabled: free, action: #selector(importProfile))
        menu.addItem(.separator())
        _ = add(tr("About DualGuard", "Über DualGuard"), action: #selector(showAbout))
        let quit = NSMenuItem(title: tr("Quit", "Beenden"), action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        menu.addItem(quit)
    }

    /// The menu bar shows it while the window is open. Without it, paste and undo also
    /// have no keyboard shortcuts.
    private func mainMenu() -> NSMenu {
        let main = NSMenu()
        func add(_ title: String) -> NSMenu {
            let menu = NSMenu(title: title)
            let entry = NSMenuItem()
            entry.submenu = menu
            main.addItem(entry)
            return menu
        }
        let app = add(appTitle)
        app.addItem(withTitle: tr("About DualGuard", "Über DualGuard"), action: #selector(showAbout), keyEquivalent: "").target = self
        app.addItem(.separator())
        app.addItem(withTitle: tr("Hide DualGuard", "DualGuard ausblenden"), action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        app.addItem(withTitle: tr("Hide Others", "Andere ausblenden"), action: #selector(NSApplication.hideOtherApplications(_:)), keyEquivalent: "h")
            .keyEquivalentModifierMask = [.command, .option]
        app.addItem(withTitle: tr("Show All", "Alle einblenden"), action: #selector(NSApplication.unhideAllApplications(_:)), keyEquivalent: "")
        app.addItem(.separator())
        app.addItem(withTitle: tr("Quit DualGuard", "DualGuard beenden"), action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")

        let edit = add(tr("Edit", "Bearbeiten"))
        edit.addItem(withTitle: tr("Undo", "Widerrufen"), action: Selector(("undo:")), keyEquivalent: "z")
        edit.addItem(withTitle: tr("Redo", "Wiederholen"), action: Selector(("redo:")), keyEquivalent: "Z")
        edit.addItem(.separator())
        edit.addItem(withTitle: tr("Cut", "Ausschneiden"), action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: tr("Copy", "Kopieren"), action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: tr("Paste", "Einsetzen"), action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: tr("Select All", "Alles auswählen"), action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")

        let window = add(tr("Window", "Fenster"))
        window.addItem(withTitle: tr("Close", "Schließen"), action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        window.addItem(withTitle: tr("Minimize", "Im Dock ablegen"), action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        window.addItem(withTitle: tr("Zoom", "Zoomen"), action: #selector(NSWindow.performZoom(_:)), keyEquivalent: "")
        NSApp.windowsMenu = window
        return main
    }

    @objc private func toggle(_ sender: NSMenuItem) {
        if let name = sender.representedObject as? String { model.toggle(name) }
    }

    @objc private func disconnect() { model.disconnect() }
    @objc private func importProfile() { model.importProfile() }

    @objc private func showAbout() {
        func info(_ key: String) -> String { Bundle.main.object(forInfoDictionaryKey: key) as? String ?? "" }
        let center = NSMutableParagraphStyle()
        center.alignment = .center
        let text: [NSAttributedString.Key: Any] = [
            .font: NSFont.systemFont(ofSize: NSFont.smallSystemFontSize), .foregroundColor: NSColor.labelColor, .paragraphStyle: center,
        ]
        let credits = NSMutableAttributedString(string: "WireGuard: \(info("WireGuardVersion"))\n", attributes: text)
        credits.append(NSAttributedString(string: repository, attributes: text.merging([.link: URL(string: repository)!]) { $1 }))
        credits.append(NSAttributedString(string: "\n" + tr("MIT License", "MIT-Lizenz"), attributes: text))
        NSApp.activate(ignoringOtherApps: true)
        NSApp.orderFrontStandardAboutPanel(options: [
            .applicationName: appTitle,
            .applicationVersion: tr("App version: ", "App-Version: ") + info("CFBundleShortVersionString"),
            .version: "",
            .credits: credits,
        ])
    }

    @objc private func showWindow() {
        if window == nil {
            let new = NSWindow(contentViewController: NSHostingController(rootView: ProfilesView(model: model)))
            new.title = appTitle
            new.isReleasedWhenClosed = false
            new.delegate = self
            new.setContentSize(NSSize(width: 800, height: UserDefaults.standard.bool(forKey: "showLog") ? 490 + LogView.height : 490))
            new.center()
            window = new
        }
        NSApp.setActivationPolicy(.regular) // in the Dock and for Cmd-Tab, like any window
        NSApp.activate(ignoringOtherApps: true)
        window?.makeKeyAndOrderFront(nil)
    }

    func windowWillClose(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory) // no icon in the Dock until the window opens
app.run()
