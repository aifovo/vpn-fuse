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

let aboutText = t(
    "VPN Fuse\n\nПриложение защищает ваш реальный IP-адрес при обрыве VPN-соединения.\n\nЕсли VPN отключается, незащищённый трафик уходит в сеть напрямую, и внешние сервисы видят настоящий адрес. Пока защита включена, такие соединения блокируются до восстановления VPN.\n\nПриложение не заменяет VPN: оно не даёт трафику уйти мимо него.",
    "VPN Fuse\n\nProtects your real IP address when the VPN connection drops.\n\nWhen the VPN disconnects, unprotected traffic goes straight to the network and external services see your real address. While protection is on, such connections are blocked until the VPN returns.\n\nThe app does not replace a VPN: it keeps traffic from leaving outside it."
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

final class Controller: NSObject, NSApplicationDelegate {
    private let statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    private let menu = NSMenu()
    private let stateLine = NSMenuItem(title: "…", action: nil, keyEquivalent: "")
    private let hintLine = NSMenuItem(title: t("Включите VPN или выключите защиту", "Connect the VPN or turn protection off"), action: nil, keyEquivalent: "")
    private let serverItem = NSMenuItem(title: t("Задать сервер…", "Set server…"), action: nil, keyEquivalent: "")
    private let serverLine = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    private var autoDetected = false
    private let toggleItem = NSMenuItem(title: t("Включить защиту", "Turn protection on"), action: nil, keyEquivalent: "")
    private let armItem = NSMenuItem(title: t("Автозагрузка", "Start at login"), action: nil, keyEquivalent: "")
    private let agentPath = ("~/Library/LaunchAgents/com.vpnfuse.menu.plist" as NSString).expandingTildeInPath
    private var timer: Timer?
    private var aboutWindow: NSWindow?
    private var armed = false
    private var configured = true
    private var previousStatus = "unknown"
    private let armedIcon = Controller.statusIcon("ShieldActive")
    private let disarmedIcon = Controller.statusIcon("ShieldInactive")

    private func installEditMenu() {
        // An accessory app has no menu bar, so ⌘A/⌘C/⌘V never reach the field
        // unless a menu declares those key equivalents.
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

    func applicationDidFinishLaunching(_ notification: Notification) {
        installEditMenu()
        // Launching the app by hand re-registers the login agent, so the
        // "stop" icon can unload it without breaking autostart for good.
        let bootstrap = run("/bin/launchctl", ["bootstrap", "gui/\(getuid())", agentPath])
        log("agent bootstrap -> \(bootstrap.status)")
        stateLine.isEnabled = false
        hintLine.isEnabled = false
        hintLine.isHidden = true
        serverLine.isEnabled = false
        serverLine.isHidden = true
        toggleItem.target = self
        toggleItem.action = #selector(toggle)
        serverItem.target = self
        serverItem.action = #selector(editServer)
        armItem.target = self
        armItem.action = #selector(toggleArmOnStart)

        menu.addItem(stateLine)
        menu.addItem(toggleItem)
        menu.addItem(.separator())
        menu.addItem(hintLine)
        menu.addItem(serverLine)
        menu.addItem(serverItem)
        menu.addItem(.separator())
        menu.addItem(armItem)
        menu.addItem(.separator())
        let about = NSMenuItem(title: t("О VPN Fuse…", "About VPN Fuse…"), action: #selector(showAbout), keyEquivalent: "")
        about.target = self
        menu.addItem(about)
        menu.addItem(.separator())
        let quit = NSMenuItem(title: t("Выход", "Quit"), action: #selector(quit), keyEquivalent: "")
        quit.target = self
        menu.addItem(quit)
        statusItem.menu = menu
        log("launch")
        refresh()
        armOnStartIfRequested()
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

    private func refresh() {
        let result = run(cli, ["status"])
        let lines = result.output.split(separator: "\n").map(String.init)
        let status = lines.first?.trimmingCharacters(in: .whitespaces) ?? "unknown"
        let hasEndpoint = lines.count > 1
        configured = hasEndpoint

        switch status {
        case "armed":
            armed = true
            stateLine.title = t("Защита включена", "Protection on")
            toggleItem.title = t("Выключить защиту", "Turn protection off")
        case "armed (no tunnel)":
            armed = true
            stateLine.title = t("VPN не подключён", "VPN not connected")
            toggleItem.title = t("Выключить защиту", "Turn protection off")
        case "paused":
            armed = false
            stateLine.title = t("Пауза", "Paused")
            toggleItem.title = t("Включить защиту", "Turn protection on")
        case "off (no endpoint)":
            armed = false
            stateLine.title = t("Сервер не задан", "Server not set")
            toggleItem.title = t("Включить защиту", "Turn protection on")
        case "off":
            armed = false
            stateLine.title = t("Защита выключена", "Protection off")
            toggleItem.title = t("Включить защиту", "Turn protection on")
        default:
            armed = false
            stateLine.title = t("Состояние неизвестно", "Unknown state")
            toggleItem.title = t("Включить защиту", "Turn protection on")
        }
        statusItem.button?.image = armed ? armedIcon : disarmedIcon
        statusItem.button?.imagePosition = .imageOnly
        hintLine.isHidden = hasEndpoint && status != "armed (no tunnel)"
        if previousStatus != status {
            log("state: \(previousStatus) -> \(status)")
            previousStatus = status
        }
        if !hasEndpoint {
            stateLine.title = t("Сервер не задан", "Server not set")
        }
        if hasEndpoint, let endpoint = lines.dropFirst().first {
            serverLine.title = t("Сервер: ", "Server: ") + endpoint.trimmingCharacters(in: .whitespaces)
            serverItem.title = t("Изменить сервер…", "Change server…")
            serverLine.isHidden = false
        } else {
            serverLine.isHidden = true
            serverItem.title = t("Задать сервер…", "Set server…")
        }
        hintLine.title = hasEndpoint
            ? t("Включите VPN или выключите защиту", "Connect the VPN or turn protection off")
            : t("Задайте сервер, чтобы включить защиту", "Set a server to enable protection")
        toggleItem.isEnabled = hasEndpoint
        if !hasEndpoint, !autoDetected, let detected = detectEndpoint() {
            autoDetected = true
            log("auto-detect endpoint \(detected)")
            apply(["--state-cmd", "endpoint", detected])
            return
        }
        armItem.state = UserDefaults.standard.bool(forKey: "armOnStart") ? .on : .off
    }

    private func armOnStartIfRequested() {
        // Without a known server the helper refuses to arm, so do not even try.
        let endpoints = run(cli, ["status"]).output.split(separator: "\n").count > 1
        guard UserDefaults.standard.bool(forKey: "armOnStart"), configured, endpoints, !armed else { return }
        apply(["--state-cmd", "on", "--flush-states"])
    }

    @objc private func toggleArmOnStart() {
        let next = !UserDefaults.standard.bool(forKey: "armOnStart")
        UserDefaults.standard.set(next, forKey: "armOnStart")
        // One switch: the app starts at login and arms the switch.
        _ = run("/usr/libexec/PlistBuddy",
                ["-c", "Set :RunAtLoad \(next ? "true" : "false")", agentPath])
        refresh()
        if next { armOnStartIfRequested() }
    }

    private func detectEndpoint() -> String? {
        // The tunnel holds several sockets to its server, so the most frequent
        // external peer is the server; a single RU Direct connection is a decoy.
        let result = run("/usr/sbin/lsof", ["-nP", "-iTCP", "-sTCP:ESTABLISHED"])
        var counts: [String: Int] = [:]
        for line in result.output.split(separator: "\n") {
            guard let arrow = line.range(of: "->") else { continue }
            let remote = line[arrow.upperBound...].split(separator: " ").first.map(String.init) ?? ""
            guard let colon = remote.lastIndex(of: ":") else { continue }
            let host = String(remote[..<colon])
            guard !host.isEmpty, !host.hasPrefix("127."), !host.hasPrefix("10."),
                  !host.hasPrefix("192.168."), !host.hasPrefix("172."), !host.hasPrefix("169.254."),
                  !host.contains(":") else { continue }
            counts[remote, default: 0] += 1
        }
        return counts.max { $0.value < $1.value }?.key
    }

    @objc private func editServer() {
        let alert = NSAlert()
        alert.messageText = t("Адрес сервера VPN", "VPN server address")
        alert.informativeText = t(
            "IP-адрес и порт, например 203.0.113.10:443. Для UDP добавьте /udp.",
            "IP address and port, for example 203.0.113.10:443. Add /udp for UDP."
        )
        let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 280, height: 24))
        field.placeholderString = "203.0.113.10:443"
        field.isEditable = true
        field.isSelectable = true
        // Prefer what the switch already uses: a fresh scan can name another
        // server of the same subscription and confuse the user.
        let stored = run(cli, ["status"]).output
            .split(separator: "\n").dropFirst().first.map(String.init)?
            .trimmingCharacters(in: .whitespaces)
        field.stringValue = stored ?? detectEndpoint() ?? ""
        alert.accessoryView = field
        alert.addButton(withTitle: t("Сохранить", "Save"))
        alert.addButton(withTitle: t("Отмена", "Cancel"))
        alert.window.initialFirstResponder = field
        NSApp.activate(ignoringOtherApps: true)
        alert.window.makeFirstResponder(field)
        field.selectText(nil)
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        let value = field.stringValue.trimmingCharacters(in: .whitespaces)
        guard value.range(of: #"^\d{1,3}(\.\d{1,3}){3}:\d{1,5}(/(tcp|udp))?$"#, options: .regularExpression) != nil else {
            let warn = NSAlert()
            warn.messageText = t("Не похоже на адрес", "That does not look like an address")
            warn.informativeText = t(
                "Нужен формат 203.0.113.10:443 или 203.0.113.10:51820/udp.",
                "Use the form 203.0.113.10:443 or 203.0.113.10:51820/udp."
            )
            warn.addButton(withTitle: t("Понятно", "OK"))
            warn.runModal()
            return
        }
        apply(["--state-cmd", "endpoint", value])
    }

    private func apply(_ args: [String]) {
        let result = run("/usr/bin/sudo", ["-n", helper] + args)
        log("action \(args.joined(separator: " ")) -> \(result.status)")
        refresh()
    }

    @objc private func toggle() {
        if armed {
            apply(["--state-cmd", "off"])
        } else {
            apply(["--state-cmd", "on", "--flush-states"])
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
            contentRect: NSRect(x: 0, y: 0, width: width, height: textHeight + 72),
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

        let button = NSButton(title: t("Понятно", "OK"), target: self, action: #selector(closeAbout))
        button.keyEquivalent = "\r"
        button.bezelStyle = .rounded
        button.translatesAutoresizingMaskIntoConstraints = false

        let content = window.contentView!
        content.addSubview(iconView)
        content.addSubview(scroll)
        content.addSubview(button)
        NSLayoutConstraint.activate([
            iconView.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 16),
            iconView.topAnchor.constraint(equalTo: content.topAnchor, constant: 16),
            iconView.widthAnchor.constraint(equalToConstant: iconSide),
            iconView.heightAnchor.constraint(equalToConstant: iconSide),
            scroll.leadingAnchor.constraint(equalTo: iconView.trailingAnchor, constant: 12),
            scroll.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -16),
            scroll.topAnchor.constraint(equalTo: content.topAnchor, constant: 16),
            scroll.bottomAnchor.constraint(equalTo: button.topAnchor, constant: -12),
            button.centerXAnchor.constraint(equalTo: content.centerXAnchor),
            button.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -12),
        ])
        aboutWindow = window
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc private func closeAbout() {
        aboutWindow?.orderOut(nil)
    }

    @objc private func quit() {
        NSApp.terminate(nil)
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        // Quit must actually unload the agent; otherwise KeepAlive revives the
        // menu a second later. The agent is loaded again at the next login when
        // autostart is on, or when the app is launched by hand.
        let bootout = Process()
        bootout.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        bootout.arguments = ["bootout", "gui/\(getuid())", agentPath]
        try? bootout.run()
        log("quit: agent bootout requested")
        return .terminateNow
    }
}

// Single instance for every launch path: launchd starts the binary directly
// and bypasses LSMultipleInstancesProhibited, so the lock is what guarantees
// one menu bar icon.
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
