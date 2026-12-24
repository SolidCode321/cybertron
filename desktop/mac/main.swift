// CyberTron for Mac: a window on the dashboard, plus the two things a web page cannot do -
// install the protection service on this Mac and remove it again (both ask for an admin password).
// The console address is fixed at build time (Info.plist CTConsole) and is the only site shown.
import AppKit
import WebKit

let console = URL(string: Bundle.main.object(forInfoDictionaryKey: "CTConsole") as! String)!
let consoleBase = console.absoluteString
let installer = Bundle.main.path(forResource: "install", ofType: "sh")!

// Written by root, so not in /tmp; the uninstaller deletes cybertron-agent.log*.
let logFile = "/var/log/cybertron-agent.log.setup"

func isProtected() -> Bool {
    FileManager.default.fileExists(atPath: "/Library/LaunchDaemons/com.cybertron.agent.plist")
}

func isConsole(_ url: URL) -> Bool {
    url.scheme == console.scheme && url.host == console.host && url.port == console.port
}

func validToken(_ s: String) -> Bool {
    s.range(of: "\\Acte_[A-Za-z0-9_-]{8,128}\\z", options: .regularExpression) != nil
}

/// The browser hands a Google sign-in back as cybertron://sso?code=… (or error=…).
func ssoResult(_ url: URL) -> String? {
    guard url.scheme == "cybertron", url.host == "sso", let q = url.query,
          q.range(of: "\\A(code|error)=[A-Za-z0-9_-]{1,128}\\z", options: .regularExpression) != nil else { return nil }
    return q
}

func shellQuote(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }

func installCommand(token: String) -> String {
    ["/bin/bash", installer, "--console", consoleBase, "--token", token].map(shellQuote).joined(separator: " ")
}

enum Outcome: String { case ok, cancelled, failed }

/// Runs a shell command as root after the standard macOS password prompt, off the main thread.
func runAsAdmin(_ command: String, prompt: String, done: @escaping (Outcome) -> Void) {
    // The command is passed as an argument, never pasted into the AppleScript source.
    let script = "on run argv\ndo shell script (item 1 of argv) with prompt (item 2 of argv) with administrator privileges\nend run"
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
    p.arguments = ["-e", script, command + " >\(logFile) 2>&1", prompt]
    let err = Pipe()
    p.standardError = err
    p.standardOutput = FileHandle.nullDevice
    DispatchQueue.global().async {
        var outcome = Outcome.failed
        if (try? p.run()) != nil {
            let text = String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            p.waitUntilExit()
            outcome = p.terminationStatus == 0 ? .ok : text.contains("(-128)") ? .cancelled : .failed
        }
        DispatchQueue.main.async { done(outcome) }
    }
}

final class App: NSObject, NSApplicationDelegate, WKNavigationDelegate, WKUIDelegate,
    WKScriptMessageHandler, WKDownloadDelegate {
    var window: NSWindow!
    var web: WKWebView!
    var busy = false
    var downloads: [WKDownload: URL] = [:]

    func applicationDidFinishLaunching(_: Notification) {
        buildMenu()
        let config = WKWebViewConfiguration()
        config.userContentController.add(self, name: "cybertron")
        // The dashboard shows "Protect this computer" when it finds this object.
        config.userContentController.addUserScript(WKUserScript(
            source: """
            window.cybertronApp = { platform: 'macos', protected: \(isProtected()),
              install: (token) => window.webkit.messageHandlers.cybertron.postMessage(token) };
            """,
            injectionTime: .atDocumentStart, forMainFrameOnly: true))
        web = WKWebView(frame: .zero, configuration: config)
        web.navigationDelegate = self
        web.uiDelegate = self
        web.allowsBackForwardNavigationGestures = true
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1120, height: 780),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable],
                          backing: .buffered, defer: false)
        window.title = "CyberTron"
        window.minSize = NSSize(width: 380, height: 500)
        window.contentView = web
        window.center()
        window.setFrameAutosaveName("main")
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        openDashboard()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_: NSApplication) -> Bool { true }

    // Any page can open such a link; the dashboard only accepts a code that matches its own secret.
    func application(_: NSApplication, open urls: [URL]) {
        guard let web = web, web.url.map(isConsole) == true, let q = urls.compactMap(ssoResult).first else { return }
        NSApp.activate(ignoringOtherApps: true)
        web.evaluateJavaScript("window.dispatchEvent(new CustomEvent('cybertron-sso', { detail: '\(q)' }))")
    }

    @objc func openDashboard() {
        web.load(URLRequest(url: URL(string: consoleBase + "/#/home")!))
    }

    @objc func reload() { web.url.map(isConsole) == true ? _ = web.reload() : openDashboard() }

    // MARK: install and uninstall

    func userContentController(_: WKUserContentController, didReceive m: WKScriptMessage) {
        guard m.frameInfo.isMainFrame, let page = m.frameInfo.request.url, isConsole(page),
              let token = m.body as? String, validToken(token), !busy else { return }
        let report = { (outcome: Outcome) in
            self.busy = false
            self.web.evaluateJavaScript(
                "window.dispatchEvent(new CustomEvent('cybertron-install', { detail: '\(outcome.rawValue)' }))")
        }
        // The page can miss an earlier "ok"; installing again would add this Mac twice.
        if isProtected() { return report(.ok) }
        busy = true
        runAsAdmin(installCommand(token: token),
                   prompt: "CyberTron needs your password to start protecting this Mac.", done: report)
    }

    @objc func uninstall() {
        guard !busy else { return }
        let a = NSAlert()
        a.messageText = "Uninstall CyberTron from this Mac?"
        a.informativeText = "This stops protecting this Mac and removes the app. Your account and its "
            + "history stay. To delete those, open Settings, then Your data, before you uninstall."
        a.addButton(withTitle: "Uninstall")
        a.addButton(withTitle: "Cancel")
        guard a.runModal() == .alertFirstButtonReturn else { return }
        guard isProtected() else { return removeApp() }
        busy = true
        runAsAdmin(["/bin/bash", installer, "--uninstall"].map(shellQuote).joined(separator: " "),
                   prompt: "CyberTron needs your password to remove itself from this Mac.") { outcome in
            self.busy = false
            if outcome == .ok { return self.removeApp() }
            if outcome == .failed { self.tell("CyberTron could not be removed", "Details are in \(logFile). Please try again.") }
        }
    }

    /// Clears the saved sign-in, moves the app to the Trash and quits.
    func removeApp() {
        WKWebsiteDataStore.default().removeData(
            ofTypes: WKWebsiteDataStore.allWebsiteDataTypes(), modifiedSince: .distantPast) {
            UserDefaults.standard.removePersistentDomain(forName: Bundle.main.bundleIdentifier!)
            NSWorkspace.shared.recycle([Bundle.main.bundleURL]) { _, error in
                DispatchQueue.main.async {
                    if error != nil { self.tell("Almost done", "This Mac is no longer protected. Now drag CyberTron from Applications to the Trash.") }
                    NSApp.terminate(nil)
                }
            }
        }
    }

    func tell(_ title: String, _ text: String) {
        let a = NSAlert()
        a.messageText = title
        a.informativeText = text
        a.runModal()
    }

    // MARK: navigation

    func webView(_: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard let url = action.request.url else { return decisionHandler(.cancel) }
        if action.shouldPerformDownload { return decisionHandler(.download) }
        if isConsole(url) || url.absoluteString == "about:blank" { return decisionHandler(.allow) }
        openOutside(url)
        decisionHandler(.cancel)
    }

    func webView(_: WKWebView, createWebViewWith _: WKWebViewConfiguration,
                 for action: WKNavigationAction, windowFeatures _: WKWindowFeatures) -> WKWebView? {
        action.request.url.map(openOutside)
        return nil
    }

    func openOutside(_ url: URL) {
        if ["https", "http", "mailto"].contains(url.scheme ?? "") { NSWorkspace.shared.open(url) }
    }

    func webView(_: WKWebView, didFailProvisionalNavigation _: WKNavigation!, withError error: Error) {
        let e = error as NSError
        // Not failures: replaced by a newer load, or handed to the browser / a download.
        if e.code == NSURLErrorCancelled || (e.domain == "WebKitErrorDomain" && e.code == 102) { return }
        web.loadHTMLString("""
            <meta name="color-scheme" content="light dark">
            <body style="font:16px -apple-system;display:grid;place-content:center;height:90vh;text-align:center">
            <h1 style="font-size:22px">Can’t reach CyberTron</h1>
            <p>Check your internet connection.\(isProtected() ? " This computer stays protected in the meantime." : "")</p>
            <p><a href="\(consoleBase)/#/home">Try again</a></p>
            """, baseURL: nil)
    }

    func webViewWebContentProcessDidTerminate(_: WKWebView) { reload() }

    // MARK: downloads ("Download my data")

    func webView(_: WKWebView, navigationAction _: WKNavigationAction, didBecome d: WKDownload) { d.delegate = self }

    func download(_ d: WKDownload, decideDestinationUsing _: URLResponse, suggestedFilename name: String,
                  completionHandler: @escaping (URL?) -> Void) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = name
        panel.beginSheetModal(for: window) { r in
            guard r == .OK, let url = panel.url else { return completionHandler(nil) }
            try? FileManager.default.removeItem(at: url) // the save panel already asked to replace it
            self.downloads[d] = url
            completionHandler(url)
        }
    }

    func downloadDidFinish(_ d: WKDownload) {
        if let url = downloads.removeValue(forKey: d) { NSWorkspace.shared.activateFileViewerSelecting([url]) }
    }

    func download(_ d: WKDownload, didFailWithError _: Error, resumeData _: Data?) {
        if downloads.removeValue(forKey: d) != nil { tell("The download did not finish", "Please try again.") }
    }

    // MARK: menu

    func buildMenu() {
        let bar = NSMenu()
        func menu(_ title: String, _ items: [NSMenuItem]) {
            let m = NSMenu(title: title)
            items.forEach(m.addItem)
            let top = NSMenuItem()
            top.submenu = m
            bar.addItem(top)
        }
        func item(_ title: String, _ action: Selector, _ key: String = "", mine: Bool = false) -> NSMenuItem {
            let i = NSMenuItem(title: title, action: action, keyEquivalent: key)
            if mine { i.target = self }
            return i
        }
        menu("CyberTron", [
            item("About CyberTron", #selector(NSApplication.orderFrontStandardAboutPanel(_:))),
            .separator(),
            item("Uninstall CyberTron…", #selector(uninstall), mine: true),
            .separator(),
            item("Hide CyberTron", #selector(NSApplication.hide(_:)), "h"),
            item("Quit CyberTron", #selector(NSApplication.terminate(_:)), "q"),
        ])
        menu("Edit", [
            item("Undo", Selector(("undo:")), "z"),
            item("Redo", Selector(("redo:")), "Z"),
            .separator(),
            item("Cut", #selector(NSText.cut(_:)), "x"),
            item("Copy", #selector(NSText.copy(_:)), "c"),
            item("Paste", #selector(NSText.paste(_:)), "v"),
            item("Select All", #selector(NSText.selectAll(_:)), "a"),
        ])
        menu("View", [
            item("Home", #selector(openDashboard), "H", mine: true),
            item("Reload", #selector(reload), "r", mine: true),
        ])
        menu("Window", [
            item("Minimize", #selector(NSWindow.performMiniaturize(_:)), "m"),
            item("Close", #selector(NSWindow.performClose(_:)), "w"),
        ])
        NSApp.mainMenu = bar
    }
}

if CommandLine.arguments.contains("--self-test") { // run by build.sh
    precondition(validToken("cte_abcDEF123-_x") && !validToken("cte_abc; rm -rf /") && !validToken("cte_abcdefgh\n"))
    precondition(isConsole(URL(string: consoleBase + "/#/home")!))
    precondition(!isConsole(URL(string: "https://evil.example/")!))
    precondition(!isConsole(URL(string: consoleBase + "@evil.example/")!))
    precondition(ssoResult(URL(string: "cybertron://sso?code=aB-_9")!) == "code=aB-_9")
    precondition(ssoResult(URL(string: "cybertron://sso?code=a'b")!) == nil && ssoResult(URL(string: "cybertron://x?code=ab")!) == nil)
    precondition(shellQuote("a'b") == "'a'\\''b'")
    precondition(FileManager.default.isReadableFile(atPath: installer))
    print("self-test ok")
    exit(0)
}

let app = App()
NSApplication.shared.delegate = app
NSApp.setActivationPolicy(.regular)
NSApp.run()
