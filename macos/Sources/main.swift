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
        NSApp.mainMenu = editMenu()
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

    /// Without a menu, paste and undo have no keyboard shortcuts.
    private func editMenu() -> NSMenu {
        let edit = NSMenu(title: "Edit")
        edit.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        edit.addItem(withTitle: "Close", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        let main = NSMenu()
        let entry = NSMenuItem()
        entry.submenu = edit
        main.addItem(entry)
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
            new.setContentSize(NSSize(width: 760, height: UserDefaults.standard.bool(forKey: "showLog") ? 490 + LogView.height : 490))
            new.center()
            window = new
        }
        NSApp.activate(ignoringOtherApps: true)
        window?.makeKeyAndOrderFront(nil)
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory) // menu bar only, no icon in the Dock
app.run()
