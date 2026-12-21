import AppKit
import Darwin
import Foundation

// Menu bar front-end. It never touches pf itself: every action goes through the
// privileged helper, and /etc/sudoers.d/vpnfuse allows exactly the
// arguments used here, so a click needs no password and no broader privilege.

let russianUI = (Locale.preferredLanguages.first ?? "en").hasPrefix("ru")

func t(_ ru: String, _ en: String) -> String {
    russianUI ? ru : en
}

let helper = "/Library/PrivilegedHelperTools/com.vpnfuse.apply"
let cli = "/usr/local/bin/vpnfuse"
let logPath = ("~/Library/Logs/VPNFuse.log" as NSString).expandingTildeInPath

func log(_ message: String) {
    let stamp = ISO8601DateFormatter().string(from: Date())
    let line = "\(stamp) \(message)\n"
    let url = URL(fileURLWithPath: logPath)
    try? FileManager.default.createDirectory(
        at: url.deletingLastPathComponent(),
        withIntermediateDirectories: true
    )
    if let handle = try? FileHandle(forWritingTo: url) {
        handle.seekToEndOfFile()
        handle.write(Data(line.utf8))
        try? handle.close()
    } else {
        try? Data(line.utf8).write(to: url)
    }
}

func announce(_ message: String) {
    NSAccessibility.post(
        element: NSApp as Any,
        notification: .announcementRequested,
        userInfo: [
            .announcement: message,
            .priority: NSAccessibilityPriorityLevel.medium.rawValue,
        ]
    )
}

let aboutText = t(
    "VPN Fuse\n\nПриложение защищает ваш реальный IP-адрес при обрыве VPN-соединения.\n\nЕсли VPN отключается, незащищённый трафик уходит в сеть напрямую, и внешние сервисы видят настоящий адрес. Пока защита включена, такие соединения блокируются до восстановления VPN.\n\nПриложение не заменяет VPN: оно не даёт трафику уйти мимо него.\n\n«Автозагрузка» запускает меню при входе в систему. «Включать защиту при входе» действует только при следующем входе и автоматически включает «Автозагрузку».\n\nАвтоопределение сервера работает только с проверенными подключёнными Network Extension VPN (app extension и system extension); остальным клиентам нужен сервер, заданный вручную.",
    "VPN Fuse\n\nProtects your real IP address when the VPN connection drops.\n\nWhen the VPN disconnects, unprotected traffic goes straight to the network and external services see your real address. While protection is on, such connections are blocked until the VPN returns.\n\nThe app does not replace a VPN: it keeps traffic from leaving outside it.\n\nStart at login launches the menu when you log in. Turn protection on at login takes effect only at the next login and automatically enables Start at login.\n\nAutomatic server detection works only with verified connected Network Extension VPNs (app extensions and system extensions); other clients need a manually set server."
)

func aboutBody() -> NSAttributedString {
    let base: [NSAttributedString.Key: Any] = [
        .font: NSFont.systemFont(ofSize: 13),
        .foregroundColor: NSColor.labelColor,
    ]
    return NSAttributedString(string: aboutText, attributes: base)
}

func run(_ path: String, _ args: [String]) -> (status: Int32, output: String) {
    guard FileManager.default.isExecutableFile(atPath: path) else {
        return (-1, "missing \(path)")
    }
    let process = Process()
    process.executableURL = URL(fileURLWithPath: path)
    process.arguments = args
    let pipe = Pipe()
    process.standardOutput = pipe
    process.standardError = pipe
    do {
        try process.run()
    } catch {
        return (-1, error.localizedDescription)
    }
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    return (process.terminationStatus, String(decoding: data, as: UTF8.self))
}

func hostPort(_ value: String) -> String {
    return value.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        .first.map(String.init) ?? value
}

func validEndpoint(_ raw: String) -> Bool {
    let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    let parts = value.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
    if parts.count == 2 && !["tcp", "udp"].contains(String(parts[1])) { return false }
    let hp = String(parts[0]).split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
    guard hp.count == 2 else { return false }
    let octets = hp[0].split(separator: ".", omittingEmptySubsequences: false)
    guard octets.count == 4 else { return false }
    for octet in octets {
        let digits = octet.utf8.allSatisfy { (48...57).contains($0) }
        guard digits, octet.count == 1 || octet.first != "0",
              let number = Int(octet), 0...255 ~= number else { return false }
    }
    let portText = String(hp[1])
    guard !portText.isEmpty, portText.count <= 5,
          portText.utf8.allSatisfy({ (48...57).contains($0) }),
          let port = Int(portText), 1...65535 ~= port else { return false }
    return true
}

struct Snapshot {
    let status: String
    let endpoints: [String]
    let autoEndpoint: Bool
    let pausedUntil: Double
    let armed: Bool
    let applyConfirmed: Bool
    let applyOutcome: String
    let applyUpdatedAt: Double
}

enum MenuState {
    case off
    case offNoEndpoint
    case armed
    case armedNoTunnel
    case armedNoEndpoint
    case paused
    case unreadable
    case unknown
    case applying

    var isArmed: Bool {
        switch self {
        case .armed, .armedNoTunnel, .armedNoEndpoint: return true
        default: return false
        }
    }
}

enum ErrorKind {
    case none
    case unreadable
    case unavailable
}

func parseSnapshot(_ text: String) -> Snapshot? {
    guard let data = text.data(using: .utf8),
          let object = try? JSONSerialization.jsonObject(with: data),
          let dict = object as? [String: Any],
          let schema = dict["schema"] as? Int, schema == 1,
          let status = dict["status"] as? String,
          let endpoints = dict["endpoints"] as? [String],
          let autoEndpoint = dict["auto_endpoint"] as? Bool,
          let pausedUntil = dict["paused_until"] as? NSNumber,
          let armed = dict["armed"] as? Bool,
          let applyConfirmed = dict["apply_confirmed"] as? Bool,
          let applyOutcome = dict["apply_outcome"] as? String
    else { return nil }
    let updated = (dict["apply_updated_at"] as? NSNumber)?.doubleValue ?? 0
    return Snapshot(
        status: status,
        endpoints: endpoints,
        autoEndpoint: autoEndpoint,
        pausedUntil: pausedUntil.doubleValue,
        armed: armed,
        applyConfirmed: applyConfirmed,
        applyOutcome: applyOutcome,
        applyUpdatedAt: updated
    )
}

func deriveState(_ snapshot: Snapshot) -> MenuState {
    switch snapshot.status {
    case "armed":
        return .armed
    case "armed (no tunnel)":
        return .armedNoTunnel
    case "paused":
        return .paused
    case "off (no endpoint)":
        return snapshot.armed ? .armedNoEndpoint : .offNoEndpoint
    case "off":
        return snapshot.endpoints.isEmpty ? .offNoEndpoint : .off
    default:
        return .unknown
    }
}

final class ServerEditor: NSObject, NSTextFieldDelegate {
    let window: NSWindow
    let field = NSTextField()
    let errorLabel = NSTextField(labelWithString: "")
    let saveButton = NSButton(title: t("Сохранить", "Save"), target: nil, action: nil)
    let cancelButton = NSButton(title: t("Отмена", "Cancel"), target: nil, action: nil)
    private var result: String?
    private var lastError = ""
    private var edited = false

    init(initial: String, storedEndpoints: [String]) {
        window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 420, height: 280),
            styleMask: [.titled],
            backing: .buffered,
            defer: false
        )
        super.init()
        window.title = storedEndpoints.isEmpty
            ? t("Задать сервер VPN", "Set VPN server")
            : t("Изменить сервер VPN", "Change VPN server")
        window.isReleasedWhenClosed = false

        let titleLabel = NSTextField(labelWithString: t("Адрес сервера", "Server address"))
        titleLabel.font = NSFont.systemFont(ofSize: 13, weight: .semibold)
        let hintBase = t(
            "IPv4-адрес и порт, например 203.0.113.10:443.\nМожно добавить протокол: /tcp или /udp.",
            "IPv4 address and port, for example 203.0.113.10:443.\nYou can add a protocol: /tcp or /udp."
        )
        let listNote: String
        if storedEndpoints.count > 1 {
            listNote = t(
                "\nСохранено адресов: \(storedEndpoints.count): \(storedEndpoints.joined(separator: ", ")). Сохранение заменит их.",
                "\nSaved addresses: \(storedEndpoints.count): \(storedEndpoints.joined(separator: ", ")). Saving will replace them."
            )
        } else {
            listNote = ""
        }
        let hintLabel = NSTextField(labelWithString: hintBase + listNote)
        hintLabel.textColor = .secondaryLabelColor
        hintLabel.font = NSFont.systemFont(ofSize: 11)
        hintLabel.maximumNumberOfLines = 5
        hintLabel.lineBreakMode = .byWordWrapping
        hintLabel.preferredMaxLayoutWidth = 380

        field.stringValue = initial
        field.placeholderString = "203.0.113.10:443"
        field.isEditable = true
        field.isSelectable = true
        field.delegate = self
        field.font = NSFont.systemFont(ofSize: 13)
        field.setAccessibilityLabel(t("Адрес сервера", "Server address"))
        field.translatesAutoresizingMaskIntoConstraints = false

        errorLabel.textColor = .systemRed
        errorLabel.font = NSFont.systemFont(ofSize: 11)
        errorLabel.maximumNumberOfLines = 2
        errorLabel.lineBreakMode = .byWordWrapping
        errorLabel.preferredMaxLayoutWidth = 380
        errorLabel.setAccessibilityLabel(t("Ошибка адреса", "Address error"))
        errorLabel.translatesAutoresizingMaskIntoConstraints = false

        cancelButton.target = self
        cancelButton.action = #selector(cancel)
        cancelButton.keyEquivalent = "\u{1b}"
        cancelButton.translatesAutoresizingMaskIntoConstraints = false
        saveButton.target = self
        saveButton.action = #selector(save)
        saveButton.keyEquivalent = "\r"
        saveButton.translatesAutoresizingMaskIntoConstraints = false

        let stack = NSStackView(views: [titleLabel, hintLabel, field, errorLabel])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 10
        stack.translatesAutoresizingMaskIntoConstraints = false
        let content = window.contentView!
        content.addSubview(stack)
        content.addSubview(cancelButton)
        content.addSubview(saveButton)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 20),
            stack.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -20),
            stack.topAnchor.constraint(equalTo: content.topAnchor, constant: 18),
            stack.bottomAnchor.constraint(equalTo: saveButton.topAnchor, constant: -18),
            hintLabel.widthAnchor.constraint(equalToConstant: 380),
            errorLabel.widthAnchor.constraint(equalToConstant: 380),
            errorLabel.heightAnchor.constraint(greaterThanOrEqualToConstant: 28),
            field.widthAnchor.constraint(equalToConstant: 380),
            saveButton.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -20),
            saveButton.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -16),
            cancelButton.trailingAnchor.constraint(equalTo: saveButton.leadingAnchor, constant: -10),
            cancelButton.centerYAnchor.constraint(equalTo: saveButton.centerYAnchor),
        ])
        content.layoutSubtreeIfNeeded()
        let fittedHeight = 18 + stack.fittingSize.height + 18 + saveButton.fittingSize.height + 16
        window.setContentSize(NSSize(width: 420, height: fittedHeight))
        validateField()
    }

    func runModal() -> String? {
        window.center()
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
        window.makeFirstResponder(field)
        field.selectText(nil)
        _ = NSApp.runModal(for: window)
        window.orderOut(nil)
        return result
    }

    private func finish(_ value: String?) {
        result = value
        NSApp.stopModal(withCode: value == nil ? .cancel : .OK)
    }

    func controlTextDidChange(_ obj: Notification) {
        edited = true
        validateField()
    }

    private func validateField() {
        let value = field.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let valid = validEndpoint(value)
        saveButton.isEnabled = valid && !value.isEmpty
        let error: String
        if valid || value.isEmpty && !edited {
            error = ""
        } else if value.isEmpty {
            error = t("Введите адрес сервера.", "Enter a server address.")
        } else {
            error = t(
                "Не похоже на адрес. Нужен формат 203.0.113.10:443, допускается /tcp или /udp.",
                "That does not look like an address. Use 203.0.113.10:443, optionally with /tcp or /udp."
            )
        }
        errorLabel.stringValue = error
        if error != lastError {
            lastError = error
            if !error.isEmpty { announce(error) }
        }
    }

    @objc private func save() {
        let value = field.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard validEndpoint(value) else {
            edited = true
            validateField()
            return
        }
        finish(value)
    }

    @objc private func cancel() {
        finish(nil)
    }
}

final class Controller: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private let statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    private let menu = NSMenu()
    private let stateLine = NSMenuItem(title: "…", action: nil, keyEquivalent: "")
    private let hintLine = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    private let recoveryItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    private let serverLine = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    private let autoDetectItem = NSMenuItem(title: t("Определять сервер автоматически", "Detect server automatically"), action: nil, keyEquivalent: "")
    private let toggleItem = NSMenuItem(title: t("Включить защиту", "Turn protection on"), action: nil, keyEquivalent: "")
    private let startAtLoginItem = NSMenuItem(title: t("Автозагрузка", "Start at login"), action: nil, keyEquivalent: "")
    private let armAtLoginItem = NSMenuItem(title: t("Включать защиту при входе", "Turn protection on at login"), action: nil, keyEquivalent: "")
    private let aboutItem = NSMenuItem(title: t("О VPN Fuse…", "About VPN Fuse…"), action: nil, keyEquivalent: "")
    private let quitItem = NSMenuItem(title: t("Выход", "Quit"), action: nil, keyEquivalent: "")
    private let pendingText = t("Применяется…", "Applying…")

    private let agentPath = ("~/Library/LaunchAgents/com.vpnfuse.menu.plist" as NSString).expandingTildeInPath
    private let launchPrefKey = "launchAtLogin"
    private let armPrefKey = "armAtLogin"
    private let legacyArmKey = "armOnStart"

    private var pendingAction = false
    private var errorKind: ErrorKind = .none
    private var menuState: MenuState = .off
    private var configured = false
    private var storedEndpoints: [String] = []
    private var currentMode = "manual"
    private var applyConfirmed = true
    private var applyOutcome = "unknown"
    private var pausedUntil: Double = 0
    private var launchAtLogin = false
    private var armAtLogin = false
    private var startupArmFailure = false
    private var previousStatus = "unknown"
    private var accessibilityStateText = "…"
    private var timer: Timer?
    private var aboutWindow: NSWindow?

    private let armedIcon = Controller.statusIcon("ShieldActive")
    private let disarmedIcon = Controller.statusIcon("ShieldInactive")
    private let errorIcon = Controller.statusIcon("ShieldError")

    private func setInfoTitle(_ item: NSMenuItem, _ text: String) {
        item.attributedTitle = nil
        item.title = text
    }

    private func installEditMenu() {
        let mainMenu = NSMenu()
        let editItem = NSMenuItem()
        let edit = NSMenu(title: t("Правка", "Edit"))
        edit.addItem(withTitle: t("Вырезать", "Cut"), action: Selector(("cut:")), keyEquivalent: "x")
        edit.addItem(withTitle: t("Копировать", "Copy"), action: Selector(("copy:")), keyEquivalent: "c")
        edit.addItem(withTitle: t("Вставить", "Paste"), action: Selector(("paste:")), keyEquivalent: "v")
        edit.addItem(withTitle: t("Выбрать всё", "Select All"), action: Selector(("selectAll:")), keyEquivalent: "a")
        editItem.submenu = edit
        mainMenu.addItem(editItem)
        NSApp.mainMenu = mainMenu
    }

    private func readRunAtLoad() -> Bool? {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: agentPath)),
              let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
              let dict = plist as? [String: Any],
              let value = dict["RunAtLoad"] as? Bool
        else { return nil }
        return value
    }

    private func writeRunAtLoad(_ value: Bool) -> Bool {
        let result = run("/usr/libexec/PlistBuddy",
                         ["-c", "Set :RunAtLoad \(value ? "true" : "false")", agentPath])
        return result.status == 0
    }

    private func installProvenance() -> (upgrade: Bool, installID: String)? {
        let path = "/Library/Application Support/VPNFuse/install-provenance.json"
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
              let object = try? JSONSerialization.jsonObject(with: data),
              let dict = object as? [String: Any],
              let upgrade = dict["upgrade"] as? Bool else { return nil }
        let installID = dict["install_id"] as? String ?? ""
        return (upgrade, installID)
    }

    private func loadLoginPrefs() {
        let defaults = UserDefaults.standard
        let provenance = installProvenance()
        let storedToken = defaults.string(forKey: "installToken")
        let newInstall = provenance != nil &&
            (!provenance!.installID.isEmpty ? storedToken != provenance!.installID
                                             : storedToken == nil)
        if let provenance = provenance, newInstall {
            if provenance.upgrade {
                if defaults.object(forKey: launchPrefKey) == nil || defaults.object(forKey: armPrefKey) == nil {
                    let plistValue = readRunAtLoad() ?? true
                    let legacy = defaults.bool(forKey: legacyArmKey)
                    launchAtLogin = plistValue || legacy
                    armAtLogin = legacy
                    defaults.set(launchAtLogin, forKey: launchPrefKey)
                    defaults.set(armAtLogin, forKey: armPrefKey)
                    defaults.removeObject(forKey: legacyArmKey)
                } else {
                    launchAtLogin = defaults.bool(forKey: launchPrefKey)
                    armAtLogin = defaults.bool(forKey: armPrefKey)
                }
            } else {
                launchAtLogin = true
                armAtLogin = false
                defaults.set(true, forKey: launchPrefKey)
                defaults.set(false, forKey: armPrefKey)
                defaults.removeObject(forKey: legacyArmKey)
            }
            if !provenance.installID.isEmpty {
                defaults.set(provenance.installID, forKey: "installToken")
            }
        } else if provenance == nil &&
                    (defaults.object(forKey: launchPrefKey) == nil || defaults.object(forKey: armPrefKey) == nil) {
            let plistValue = readRunAtLoad() ?? true
            let legacy = defaults.bool(forKey: legacyArmKey)
            launchAtLogin = plistValue || legacy
            armAtLogin = legacy
            defaults.set(launchAtLogin, forKey: launchPrefKey)
            defaults.set(armAtLogin, forKey: armPrefKey)
            defaults.removeObject(forKey: legacyArmKey)
        } else {
            launchAtLogin = defaults.bool(forKey: launchPrefKey)
            armAtLogin = defaults.bool(forKey: armPrefKey)
        }
        if armAtLogin && !launchAtLogin {
            launchAtLogin = true
            defaults.set(true, forKey: launchPrefKey)
        }
        _ = writeRunAtLoad(launchAtLogin)
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        installEditMenu()
        loadLoginPrefs()
        menu.autoenablesItems = false
        stateLine.isEnabled = false
        hintLine.isEnabled = false
        stateLine.isHidden = false
        hintLine.isHidden = true
        serverLine.isHidden = false
        recoveryItem.isHidden = true
        recoveryItem.target = self
        recoveryItem.action = #selector(copyRecovery)
        toggleItem.target = self
        toggleItem.action = #selector(toggle)
        serverLine.target = self
        serverLine.action = #selector(editServer)
        autoDetectItem.target = self
        autoDetectItem.action = #selector(detectAuto)
        startAtLoginItem.target = self
        startAtLoginItem.action = #selector(toggleStartAtLogin)
        armAtLoginItem.target = self
        armAtLoginItem.action = #selector(toggleArmAtLogin)
        aboutItem.target = self
        aboutItem.action = #selector(showAbout)
        quitItem.target = self
        quitItem.action = #selector(quit)

        menu.addItem(stateLine)
        menu.addItem(toggleItem)
        menu.addItem(hintLine)
        menu.addItem(recoveryItem)
        menu.addItem(.separator())
        menu.addItem(serverLine)
        menu.addItem(autoDetectItem)
        menu.addItem(.separator())
        menu.addItem(startAtLoginItem)
        menu.addItem(armAtLoginItem)
        menu.addItem(.separator())
        menu.addItem(aboutItem)
        menu.addItem(.separator())
        menu.addItem(quitItem)
        menu.delegate = self
        if let button = statusItem.button {
            button.target = self
            button.action = #selector(statusItemClicked(_:))
            button.sendAction(on: [.leftMouseUp, .rightMouseUp])
            button.imagePosition = .imageOnly
        }
        log("launch")
        refresh()
        armAtLoginIfRequested()
        timer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in
            self?.refresh()
        }
    }

    private static func statusIcon(_ name: String) -> NSImage {
        let size = NSSize(width: 18, height: 18)
        let image = NSImage(size: size)
        for resource in [name, "\(name)@2x"] {
            guard let url = Bundle.main.url(forResource: resource, withExtension: "png"),
                  let data = try? Data(contentsOf: url),
                  let rep = NSBitmapImageRep(data: data) else { continue }
            rep.size = size
            image.addRepresentation(rep)
        }
        image.isTemplate = true
        image.accessibilityDescription = "VPN Fuse"
        return image
    }

    func menuWillOpen(_ menu: NSMenu) {
        refresh()
    }

    @objc private func statusItemClicked(_ sender: Any?) {
        let event = NSApp.currentEvent
        let option = event?.modifierFlags.contains(.option) ?? false
        if event?.type == .leftMouseUp && option && canToggleNow {
            toggle()
            return
        }
        showMenu()
    }

    private func showMenu() {
        statusItem.menu = menu
        statusItem.button?.performClick(nil)
        statusItem.menu = nil
    }

    private func updateAccessibility() {
        guard let button = statusItem.button else { return }
        button.setAccessibilityLabel("VPN Fuse")
        button.setAccessibilityValue(accessibilityStateText)
        button.setAccessibilityHelp(t("Обычный клик открывает меню; Option-click переключает защиту.", "Click opens the menu; Option-click toggles protection."))
        button.toolTip = t("VPN Fuse — \(accessibilityStateText). Option-click — переключить защиту.", "VPN Fuse — \(accessibilityStateText). Option-click toggles protection.")
    }

    private var canToggleNow: Bool {
        if pendingAction || errorKind != .none || menuState == .unreadable || menuState == .unknown {
            return false
        }
        switch menuState {
        case .armed, .armedNoTunnel, .armedNoEndpoint:
            return true
        case .paused, .off, .offNoEndpoint:
            return configured
        default:
            return false
        }
    }

    private func updateActionsEnabled() {
        let readable = errorKind == .none && !pendingAction
        toggleItem.isEnabled = readable && canToggleNow
        serverLine.isEnabled = readable && currentMode == "manual"
        autoDetectItem.isEnabled = readable
        startAtLoginItem.isEnabled = !pendingAction
        armAtLoginItem.isEnabled = !pendingAction
        recoveryItem.isEnabled = errorKind == .unreadable && !pendingAction
        aboutItem.isEnabled = true
        quitItem.isEnabled = true
    }

    private func updateLoginCheckmarks() {
        startAtLoginItem.state = launchAtLogin ? .on : .off
        armAtLoginItem.state = armAtLogin ? .on : .off
    }

    private func enterError(_ kind: ErrorKind) {
        let wasUnreadable = errorKind == .unreadable
        errorKind = kind
        menuState = kind == .unreadable ? .unreadable : .unknown
        configured = false
        storedEndpoints = []
        applyConfirmed = false
        setInfoTitle(
            stateLine,
            kind == .unreadable ? t("Состояние не читается", "State unreadable") : t("Не удалось определить состояние", "Could not determine state")
        )
        let hint: String
        if kind == .unreadable {
            hint = t(
                "Не удалось проверить состояние защиты. Изменения недоступны; скопируйте команду восстановления и выполните её в Терминале.",
                "Could not check protection state. Changes are unavailable; copy the recovery command and run it in Terminal."
            )
        } else {
            hint = t(
                "Не удалось получить состояние VPN Fuse. Проверьте установку или журнал VPN Fuse.",
                "Could not read VPN Fuse state. Check the installation or the VPN Fuse log."
            )
        }
        setInfoTitle(hintLine, hint)
        hintLine.isHidden = false
        setInfoTitle(serverLine, t("Сервер: недоступен", "Server: unavailable"))
        serverLine.isHidden = false
        serverLine.toolTip = nil
        serverLine.setAccessibilityLabel(t("Сервер: недоступен", "Server: unavailable"))
        autoDetectItem.state = .off
        toggleItem.title = t("Включить защиту", "Turn protection on")
        recoveryItem.title = t("Скопировать команду: sudo vpnfuse reset", "Copy command: sudo vpnfuse reset")
        recoveryItem.isHidden = kind != .unreadable
        updateLoginCheckmarks()
        statusItem.button?.image = errorIcon
        accessibilityStateText = kind == .unreadable
            ? t("состояние не читается", "state unreadable")
            : t("состояние не определено", "state unavailable")
        updateAccessibility()
        updateActionsEnabled()
        if previousStatus != "unreadable" || !wasUnreadable {
            log("state: \(previousStatus) -> \(kind == .unreadable ? "unreadable" : "unknown")")
        }
        previousStatus = kind == .unreadable ? "unreadable" : "unknown"
    }

    private func refresh() {
        if pendingAction { return }
        let result = run(cli, ["status", "--json"])
        if result.status == 2 {
            enterError(.unreadable)
            return
        }
        if result.status != 0 {
            log("snapshot failed rc=\(result.status) \(result.output.prefix(400))")
            enterError(.unavailable)
            return
        }
        guard let snapshot = parseSnapshot(result.output) else {
            log("snapshot malformed")
            enterError(.unavailable)
            return
        }
        let state = deriveState(snapshot)
        if state == .unknown {
            log("snapshot unknown status=\(snapshot.status)")
            enterError(.unavailable)
            return
        }
        errorKind = .none
        menuState = state
        configured = !snapshot.endpoints.isEmpty
        storedEndpoints = snapshot.endpoints
        currentMode = snapshot.autoEndpoint ? "auto" : "manual"
        applyConfirmed = snapshot.applyConfirmed
        applyOutcome = snapshot.applyOutcome
        pausedUntil = snapshot.pausedUntil
        if previousStatus != snapshot.status {
            log("state: \(previousStatus) -> \(snapshot.status)")
            previousStatus = snapshot.status
        }
        updateUI()
    }

    private func updateUI() {
        let hasEndpoint = !storedEndpoints.isEmpty
        if hasEndpoint {
            let first = storedEndpoints[0]
            let suffix = storedEndpoints.count > 1 ? " (+\(storedEndpoints.count - 1))" : ""
            setInfoTitle(serverLine, t("Сервер: ", "Server: ") + first + suffix)
            let fullList = t("Все серверы: ", "All servers: ") + storedEndpoints.joined(separator: ", ")
            serverLine.toolTip = fullList
            serverLine.setAccessibilityLabel(fullList)
        } else {
            setInfoTitle(serverLine, t("Сервер не задан", "Server not set"))
            serverLine.toolTip = nil
            serverLine.setAccessibilityLabel(t("Сервер не задан", "Server not set"))
        }
        if currentMode == "auto" {
            serverLine.setAccessibilityHelp(t("Автоопределение включено; снимите галочку, чтобы изменить сервер.", "Automatic detection is on; uncheck it to change the server."))
        } else if hasEndpoint {
            serverLine.setAccessibilityHelp(t("Нажмите, чтобы изменить сервер.", "Click to change the server."))
        } else {
            serverLine.setAccessibilityHelp(t("Нажмите, чтобы задать сервер.", "Click to set the server."))
        }
        serverLine.isHidden = false

        autoDetectItem.state = currentMode == "auto" ? .on : .off
        updateLoginCheckmarks()
        recoveryItem.isHidden = true

        let headerText: String
        var hintText = ""
        let icon: NSImage
        var iconOverride: NSImage?
        switch menuState {
        case .off:
            headerText = t("Защита выключена", "Protection off")
            icon = disarmedIcon
            toggleItem.title = t("Включить защиту", "Turn protection on")
        case .offNoEndpoint:
            headerText = t("Защита выключена", "Protection off")
            icon = disarmedIcon
            toggleItem.title = t("Включить защиту", "Turn protection on")
            hintText = currentMode == "auto"
                ? t("Автоопределение работает только с проверенными Network Extension VPN; снимите галочку, чтобы задать сервер вручную.", "Automatic detection works only with verified Network Extension VPNs; uncheck it to set the server manually.")
                : t("Задайте сервер, чтобы включить защиту", "Set a server to enable protection")
        case .armed:
            headerText = t("Защита включена", "Protection on")
            icon = armedIcon
            toggleItem.title = t("Выключить защиту", "Turn protection off")
        case .armedNoTunnel:
            headerText = t("Защита включена — VPN не подключён", "Protection on — VPN not connected")
            icon = armedIcon
            toggleItem.title = t("Выключить защиту", "Turn protection off")
            hintText = t("Интернет заблокирован. Подключите VPN или выключите защиту.", "Internet is blocked. Connect the VPN or turn protection off.")
        case .armedNoEndpoint:
            headerText = t("Защита вооружена — сервер не задан", "Protection armed — server not set")
            icon = armedIcon
            toggleItem.title = t("Выключить защиту", "Turn protection off")
            hintText = t("Защита включится, когда появится сервер; выключите защиту, чтобы отменить.", "Protection will turn on when a server appears; turn protection off to cancel.")
        case .paused:
            let until = formatPauseDate(pausedUntil)
            headerText = t("Пауза до \(until)", "Paused until \(until)")
            icon = disarmedIcon
            toggleItem.title = t("Снять паузу и включить защиту", "Resume protection")
            hintText = hasEndpoint
                ? t("Интернет не блокируется до окончания паузы.", "Internet is not blocked until the pause ends.")
                : t("Задайте сервер, чтобы снять паузу и включить защиту.", "Set a server to resume protection.")
        default:
            headerText = t("Не удалось определить состояние", "Could not determine state")
            icon = errorIcon
            toggleItem.title = t("Включить защиту", "Turn protection on")
            hintText = t("Проверьте установку или журнал VPN Fuse.", "Check the VPN Fuse installation or log.")
        }

        if !applyConfirmed {
            setInfoTitle(stateLine, t("Правила не подтверждены", "Rules not confirmed"))
            hintText = t(
                "Настройка сохранена, но применение не подтверждено. VPN Fuse повторит попытку; подробности в журнале.",
                "The setting is saved, but apply is not confirmed. VPN Fuse will retry; see the log."
            )
            accessibilityStateText = t("правила не подтверждены", "rules not confirmed")
            iconOverride = errorIcon
        } else {
            setInfoTitle(stateLine, headerText)
            accessibilityStateText = headerText
        }
        if startupArmFailure {
            let failure = t("Не удалось включить защиту при входе. Подробности в журнале.", "Could not turn protection on at login. See the log.")
            hintText = hintText.isEmpty ? failure : hintText + " " + failure
        }
        setInfoTitle(hintLine, hintText)
        hintLine.isHidden = hintText.isEmpty
        statusItem.button?.image = iconOverride ?? icon
        updateAccessibility()
        updateActionsEnabled()
    }

    private func formatPauseDate(_ epoch: Double) -> String {
        let date = Date(timeIntervalSince1970: epoch)
        let formatter = DateFormatter()
        formatter.locale = Locale.current
        if Calendar.current.isDateInToday(date) {
            formatter.dateFormat = "HH:mm"
        } else {
            formatter.dateFormat = "dd.MM HH:mm"
        }
        return formatter.string(from: date)
    }

    private func armAtLoginIfRequested() {
        guard CommandLine.arguments.contains("--login"), armAtLogin else { return }
        if errorKind != .none {
            log("startup arm skipped: state \(errorKind == .unreadable ? "unreadable" : "unknown")")
            return
        }
        switch menuState {
        case .armed, .armedNoTunnel, .armedNoEndpoint:
            return
        case .paused:
            log("startup arm skipped: pause is active")
            return
        case .offNoEndpoint where currentMode == "manual":
            log("startup arm skipped: manual mode has no endpoint")
            return
        default:
            break
        }
        DispatchQueue.global(qos: .utility).async {
            var attempts = 0
            var finalStatus: Int32 = -1
            while attempts < 3 {
                let result = run("/usr/bin/sudo", ["-n", helper, "--state-cmd", "on", "--flush-states"])
                finalStatus = result.status
                if result.status == 0 || result.status != 75 { break }
                attempts += 1
                if attempts < 3 { Thread.sleep(forTimeInterval: 5.0 * Double(attempts)) }
            }
            DispatchQueue.main.async {
                if finalStatus == 0 {
                    log("startup arm applied")
                    self.startupArmFailure = false
                    self.refresh()
                } else {
                    log("startup arm failed rc=\(finalStatus)")
                    self.startupArmFailure = true
                    self.refresh()
                }
            }
        }
    }

    @objc private func toggleStartAtLogin() {
        if pendingAction { return }
        let next = !launchAtLogin
        if !writeRunAtLoad(next) {
            showAlert(t("Не удалось изменить автозапуск", "Could not change start at login"),
                      t("Проверьте файл LaunchAgent и журнал VPN Fuse.", "Check the LaunchAgent file and the VPN Fuse log."))
            updateLoginCheckmarks()
            return
        }
        launchAtLogin = next
        UserDefaults.standard.set(launchAtLogin, forKey: launchPrefKey)
        if !next && armAtLogin {
            armAtLogin = false
            UserDefaults.standard.set(false, forKey: armPrefKey)
        }
        refresh()
        announce(launchAtLogin
            ? t("Автозагрузка включена", "Start at login enabled")
            : t("Автозагрузка выключена", "Start at login disabled"))
    }

    @objc private func toggleArmAtLogin() {
        if pendingAction { return }
        let next = !armAtLogin
        if next && !launchAtLogin {
            if !writeRunAtLoad(true) {
                showAlert(t("Не удалось изменить настройки входа", "Could not change login settings"),
                          t("Проверьте файл LaunchAgent и журнал VPN Fuse.", "Check the LaunchAgent file and the VPN Fuse log."))
                updateLoginCheckmarks()
                return
            }
            launchAtLogin = true
            UserDefaults.standard.set(true, forKey: launchPrefKey)
        }
        armAtLogin = next
        UserDefaults.standard.set(armAtLogin, forKey: armPrefKey)
        refresh()
        announce(armAtLogin
            ? t("Защита будет включаться при следующем входе", "Protection will turn on at the next login")
            : t("Включение защиты при входе выключено", "Turn protection on at login disabled"))
    }

    @objc private func copyRecovery() {
        guard errorKind == .unreadable else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString("sudo vpnfuse reset", forType: .string)
        log("recovery command copied")
        announce(t("Команда восстановления скопирована", "Recovery command copied"))
    }

    private func showAlert(_ title: String, _ message: String) {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        alert.addButton(withTitle: t("Понятно", "OK"))
        alert.runModal()
    }

    private func showConfirm(title: String, message: String, confirmTitle: String) -> Bool {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        let cancel = alert.addButton(withTitle: t("Отмена", "Cancel"))
        cancel.keyEquivalent = "\u{1b}"
        alert.addButton(withTitle: confirmTitle)
        return alert.runModal() == .alertSecondButtonReturn
    }

    @objc private func detectAuto() {
        if pendingAction || errorKind != .none { return }
        if currentMode == "auto" {
            apply(["--state-cmd", "endpoint", "--manual"], successMessage: t("Режим: вручную", "Mode: manual"))
        } else {
            apply(["--state-cmd", "endpoint", "--auto"], successMessage: t("Режим: автоопределение", "Mode: automatic"))
        }
    }

    private func tcpEquivalent(_ value: String) -> String {
        return value.hasSuffix("/tcp") ? String(value.dropLast(4)) : value
    }

    private func endpointIsNoOp(_ value: String, stored: [String]) -> Bool {
        guard let first = stored.first else { return false }
        if value == first { return true }
        let hosts = Set(stored.map { hostPort($0) })
        if hosts.count == 1 && hosts.contains(hostPort(value)) {
            let normalized = tcpEquivalent(value)
            if stored.contains(where: { tcpEquivalent($0) == normalized }) { return true }
        }
        return false
    }

    @objc private func editServer() {
        if pendingAction || errorKind != .none { return }
        if currentMode != "manual" { return }
        let stored = storedEndpoints
        var prefill = stored.first ?? ""
        while true {
            let editor = ServerEditor(initial: prefill, storedEndpoints: stored)
            guard let raw = editor.runModal() else { return }
            let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard validEndpoint(value) else { continue }
            if endpointIsNoOp(value, stored: stored) {
                refresh()
                return
            }
            let distinct = Set(stored.map { hostPort($0) })
            if distinct.count > 1 {
                let message = t(
                    "Будут удалены сохранённые адреса: \(stored.joined(separator: ", ")). Новый адрес: \(value).",
                    "Saved addresses will be removed: \(stored.joined(separator: ", ")). New address: \(value)."
                )
                if !showConfirm(title: t("Заменить сохранённые серверы?", "Replace saved servers?"),
                                message: message,
                                confirmTitle: t("Заменить", "Replace")) {
                    prefill = value
                    continue
                }
            }
            apply(["--state-cmd", "endpoint", "--replace", value],
                  successMessage: t("Сервер изменён", "Server changed"))
            return
        }
    }

    private func helperError(status: Int32, output: String) -> (String, String) {
        let content = output.lowercased()
        if status == 75 {
            return (
                t("Применяется другим процессом", "Another apply is in progress"),
                t("Подождите и повторите.", "Wait and try again.")
            )
        }
        if status == 76 {
            return (
                t("Правила не подтверждены", "Rules not confirmed"),
                t("Настройка могла быть сохранена, но правила не подтверждены. VPN Fuse повторит попытку в течение 30 секунд. Подробности в журнале.",
                  "The setting may have been saved, but the rules are not confirmed. VPN Fuse will retry within 30 seconds. See the log.")
            )
        }
        if status == 2 || content.contains("state unreadable") {
            return (
                t("Состояние не читается", "State unreadable"),
                t("Изменение не применено: состояние защиты не читается. Скопируйте команду восстановления.", "The change was not applied: protection state is unreadable. Copy the recovery command.")
            )
        }
        if status < 0 || content.contains("sudo:") || content.contains("password is required")
            || content.contains("missing /") || content.contains("permission denied") || content.contains("not in the sudoers") {
            return (
                t("Не удалось выполнить действие", "Could not perform the action"),
                t("Проверьте установку VPN Fuse или права доступа; подробности в журнале.", "Check the VPN Fuse installation or permissions; see the log.")
            )
        }
        return (
            t("Не удалось применить изменение", "Could not apply the change"),
            t("Подробности записаны в журнал VPN Fuse (~/Library/Logs/VPNFuse.log).", "Details were written to the VPN Fuse log (~/Library/Logs/VPNFuse.log).")
        )
    }

    private func apply(_ args: [String], successMessage: String? = nil) {
        if pendingAction { return }
        pendingAction = true
        setInfoTitle(stateLine, pendingText)
        accessibilityStateText = t("применяется", "applying")
        updateAccessibility()
        updateActionsEnabled()
        announce(pendingText)
        let argsCopy = args
        DispatchQueue.global(qos: .userInitiated).async {
            let result = run("/usr/bin/sudo", ["-n", helper] + argsCopy)
            let raw = result.output.trimmingCharacters(in: .whitespacesAndNewlines)
            DispatchQueue.main.async {
                self.pendingAction = false
                log("action \(argsCopy.joined(separator: " ")) -> \(result.status)")
                if !raw.isEmpty {
                    log("action output: \(String(raw.prefix(4000)))")
                }
                if result.status == 0 {
                    self.startupArmFailure = false
                }
                self.refresh()
                if result.status == 0 {
                    let message = successMessage ?? self.accessibilityStateText
                    announce(t("Готово: ", "Done: ") + message)
                } else {
                    let mapped = self.helperError(status: result.status, output: raw)
                    self.showAlert(mapped.0, mapped.1)
                }
            }
        }
    }

    @objc private func toggle() {
        if !canToggleNow { return }
        switch menuState {
        case .armed, .armedNoTunnel, .armedNoEndpoint:
            apply(["--state-cmd", "off"], successMessage: t("Защита выключена", "Protection off"))
        case .paused:
            apply(["--state-cmd", "on", "--flush-states"], successMessage: t("Защита включена", "Protection on"))
        default:
            apply(["--state-cmd", "on", "--flush-states"], successMessage: t("Защита включена", "Protection on"))
        }
    }

    @objc private func showAbout() {
        if let window = aboutWindow {
            window.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            return
        }
        let body = aboutBody()
        let width: CGFloat = 460
        let iconSide: CGFloat = 64
        let textWidth = width - 16 - iconSide - 12 - 16
        let bounds = body.boundingRect(
            with: NSSize(width: textWidth, height: .greatestFiniteMagnitude),
            options: [.usesLineFragmentOrigin, .usesFontLeading]
        )
        let textHeight = max(ceil(bounds.height) + 8, iconSide)
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: width, height: textHeight + 32),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        window.title = t("О VPN Fuse", "About VPN Fuse")
        window.isReleasedWhenClosed = false

        let iconView = NSImageView()
        let appIcon = Bundle.main.url(forResource: "AppIcon", withExtension: "icns")
            .flatMap { NSImage(contentsOf: $0) }
            ?? NSApp.applicationIconImage
            ?? NSImage(named: NSImage.applicationIconName)
        iconView.image = appIcon
        iconView.imageScaling = .scaleProportionallyUpOrDown
        iconView.translatesAutoresizingMaskIntoConstraints = false

        let text = NSTextView(frame: NSRect(x: 0, y: 0, width: textWidth, height: textHeight))
        text.textStorage?.setAttributedString(body)
        text.isEditable = false
        text.drawsBackground = false
        text.isSelectable = true
        text.textColor = .labelColor
        text.textContainerInset = .zero
        let scroll = NSScrollView(frame: .zero)
        scroll.documentView = text
        scroll.hasVerticalScroller = false
        scroll.drawsBackground = false
        scroll.translatesAutoresizingMaskIntoConstraints = false

        let content = window.contentView!
        content.addSubview(iconView)
        content.addSubview(scroll)
        NSLayoutConstraint.activate([
            iconView.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 16),
            iconView.topAnchor.constraint(equalTo: content.topAnchor, constant: 16),
            iconView.widthAnchor.constraint(equalToConstant: iconSide),
            iconView.heightAnchor.constraint(equalToConstant: iconSide),
            scroll.leadingAnchor.constraint(equalTo: iconView.trailingAnchor, constant: 12),
            scroll.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -16),
            scroll.topAnchor.constraint(equalTo: content.topAnchor, constant: 16),
            scroll.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -16),
        ])
        aboutWindow = window
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    private func confirmQuitIfNeeded() -> Bool {
        let offState = menuState == .off || menuState == .offNoEndpoint
        let needsConfirm = pendingAction || errorKind != .none || !offState || !applyConfirmed
        if !needsConfirm { return true }
        let title = t("Завершить VPN Fuse?", "Quit VPN Fuse?")
        let message: String
        if pendingAction {
            message = t(
                "Применение ещё выполняется. Если завершить сейчас, оно может закончиться без значка меню. Завершить?",
                "An apply is still running. If you quit now, it may finish without the menu icon. Quit?"
            )
        } else if errorKind == .unreadable {
            message = t(
                "Состояние защиты не читается, правила могут оставаться блокирующими. Чтобы снять защиту, выполните sudo vpnfuse off.",
                "Protection state is unreadable and rules may still block traffic. To turn protection off, run sudo vpnfuse off."
            )
        } else if errorKind == .unavailable {
            message = t(
                "Не удалось определить состояние защиты; оно может остаться включённым. Чтобы снять защиту, выполните sudo vpnfuse off.",
                "Protection state could not be determined and may remain on. To turn protection off, run sudo vpnfuse off."
            )
        } else if !applyConfirmed {
            message = t(
                "Правила не подтверждены; состояние защиты после выхода может остаться неопределённым. Проверьте журнал или выполните sudo vpnfuse off.",
                "Rules are not confirmed; protection state may remain uncertain after quitting. Check the log or run sudo vpnfuse off."
            )
        } else if menuState == .paused {
            message = t(
                "Защита на паузе; после окончания паузы правила снова начнут блокировать трафик. Выключить её можно командой sudo vpnfuse off. Завершить?",
                "Protection is paused; after the pause ends the rules will block traffic again. To turn it off, run sudo vpnfuse off. Quit?"
            )
        } else {
            message = t(
                "Защита останется включённой после выхода из меню. Выключить её можно командой sudo vpnfuse off или снова открыв VPN Fuse. Меню вернётся при входе, если включена «Автозагрузка».",
                "Protection will stay on after the menu quits. To turn it off, run sudo vpnfuse off or open VPN Fuse again. The menu returns at login if Start at login is on."
            )
        }
        return showConfirm(title: title, message: message, confirmTitle: t("Завершить", "Quit"))
    }

    @objc private func quit() {
        if !confirmQuitIfNeeded() { return }
        NSApp.terminate(nil)
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        let bootout = Process()
        bootout.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        bootout.arguments = ["bootout", "gui/\(getuid())", agentPath]
        try? bootout.run()
        log("quit: agent bootout requested")
        return .terminateNow
    }
}

let lockPath = ("~/Library/Application Support/VPNFuse/menu.lock" as NSString).expandingTildeInPath
try? FileManager.default.createDirectory(
    at: URL(fileURLWithPath: lockPath).deletingLastPathComponent(),
    withIntermediateDirectories: true
)
let lockFD = open(lockPath, O_CREAT | O_RDWR, 0o644)
if lockFD < 0 || flock(lockFD, LOCK_EX | LOCK_NB) != 0 {
    exit(0)
}

let app = NSApplication.shared
let controller = Controller()
app.delegate = controller
app.setActivationPolicy(.accessory)
app.run()
