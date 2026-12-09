import AppKit
import WebKit
import Foundation
import Darwin
import ApplicationServices
import CoreGraphics
import UniformTypeIdentifiers

private final class LoopbackNoRedirectDelegate: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession,
                    task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

@MainActor
final class Delegate: NSObject, NSApplicationDelegate, WKNavigationDelegate, WKScriptMessageHandler, WKScriptMessageHandlerWithReply {
    var window: NSWindow!
    var web: WKWebView!
    var placeholder: NSTextField!
    private var initialization: GuestInitializationDriver?
    private var credentials: GuestInitializationDriver.Credentials?
    private var connecting = false
    private var sheetPresented = false
    private var checkoutOpening = false
    private var lastCheckoutOpenAt: Date = .distantPast
    private var cancellingInitialization = false
    private var teardownGeneration: UInt64 = 0
    private var teardownTask: Task<Void, Never>?
    private var powerActivity: NSObjectProtocol?
    private var localToken: String?
    private lazy var loopbackSession: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        cfg.httpCookieStorage = nil
        cfg.httpShouldSetCookies = false
        cfg.urlCache = nil
        cfg.timeoutIntervalForRequest = 5
        cfg.timeoutIntervalForResource = 5
        return URLSession(configuration: cfg, delegate: LoopbackNoRedirectDelegate(), delegateQueue: nil)
    }()

    func applicationDidFinishLaunching(_ notification: Notification) {
        let main = NSMenu(), item = NSMenuItem(), menu = NSMenu()
        main.addItem(item)
        menu.addItem(withTitle: "退出 Gold VM Manager", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        item.submenu = menu
        let fileItem = NSMenuItem(title: "文件", action: nil, keyEquivalent: "")
        let fileMenu = NSMenu(title: "文件")
        fileMenu.addItem(withTitle: "关闭窗口", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        fileItem.submenu = fileMenu
        main.addItem(fileItem)
        let editItem = NSMenuItem(title: "编辑", action: nil, keyEquivalent: ""), edit = NSMenu(title: "编辑")
        edit.addItem(withTitle: "撤销", action: NSSelectorFromString("undo:"), keyEquivalent: "z")
        let redo = edit.addItem(withTitle: "重做", action: NSSelectorFromString("redo:"), keyEquivalent: "z")
        redo.keyEquivalentModifierMask = [.command,.shift]
        edit.addItem(.separator())
        for (title,selector,key) in [("剪切","cut:","x"),("复制","copy:","c"),("粘贴","paste:","v"),("全选","selectAll:","a")] {
            edit.addItem(withTitle: title, action: NSSelectorFromString(selector), keyEquivalent: key)
        }
        editItem.submenu = edit; main.addItem(editItem)
        let viewItem = NSMenuItem(title: "显示", action: nil, keyEquivalent: ""), view = NSMenu(title: "显示")
        let reload = view.addItem(withTitle: "重新连接并刷新界面", action: #selector(reloadInterface), keyEquivalent: "r"); reload.target = self
        let cancel = view.addItem(withTitle: "停止自动初始化（不关闭 VM）", action: #selector(cancelInitialization), keyEquivalent: "."); cancel.target = self
        let permissions = view.addItem(withTitle:"检查自动初始化权限…",action:#selector(checkInitializationPermissions),keyEquivalent:"");permissions.target=self
        viewItem.submenu = view; main.addItem(viewItem); NSApp.mainMenu = main
        window = NSWindow(contentRect: NSRect(x:0,y:0,width:1280,height:860), styleMask:[.titled,.closable,.miniaturizable,.resizable], backing:.buffered,defer:false)
        window.title = "Gold VM Manager · 本机虚拟机与共享目录"; window.minSize = NSSize(width:900,height:650); window.center()
        let config = WKWebViewConfiguration()
        config.userContentController.add(self,name:"startGuestInitialization")
        config.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "openGitHubLogin")
        config.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "saveYamlTemplate")
        config.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "openExternalCheckout")
        config.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "pickLicenseFile")
        web = WKWebView(frame:window.contentView!.bounds,configuration:config)
        web.autoresizingMask = [.width,.height]; web.navigationDelegate = self
        window.contentView!.addSubview(web)
        placeholder = NSTextField(labelWithString:"正在连接本机管理服务…")
        placeholder.font = .systemFont(ofSize:17,weight:.medium); placeholder.alignment = .center
        placeholder.frame = NSRect(x:230,y:390,width:820,height:60)
        placeholder.autoresizingMask = [.minXMargin,.maxXMargin,.minYMargin,.maxYMargin]
        window.contentView!.addSubview(placeholder)
        window.makeKeyAndOrderFront(nil); NSApp.activate(ignoringOtherApps:true)
        connect()
    }

    nonisolated static func drainBounded(_ handle: FileHandle, maxBytes: Int = 8192) -> Data {
        var buf = Data()
        while true {
            guard let chunk = try? handle.read(upToCount: 4096), !chunk.isEmpty else {
                break
            }
            buf.append(chunk)
            if buf.count > maxBytes * 2 {
                buf.removeFirst(buf.count - maxBytes)
            }
        }
        if buf.count > maxBytes {
            buf.removeFirst(buf.count - maxBytes)
        }
        return buf
    }

    nonisolated private static func stripControlAndBidi(_ text: String) -> String {
        var scalars = String.UnicodeScalarView()
        for scalar in text.unicodeScalars {
            let v = scalar.value
            if v <= 0x001F || (v >= 0x007F && v <= 0x009F)
                || (v >= 0x200B && v <= 0x200F)
                || (v >= 0x202A && v <= 0x202E)
                || (v >= 0x2066 && v <= 0x2069) {
                continue
            }
            scalars.append(scalar)
        }
        return String(scalars)
    }

    nonisolated static func parseBootstrapErrorMessage(fromStderr errData: Data) -> String? {
        let text = String(decoding: errData, as: UTF8.self)
        guard let regex = try? NSRegularExpression(
            pattern: "^GVM_BOOTSTRAP_ERROR=([a-z0-9_]+)(?:;version=([0-9]{1,3}(?:\\.[0-9]{1,3}){2}))?$"
        ) else {
            return nil
        }
        for rawLine in text.split(whereSeparator: { $0 == "\n" || $0 == "\r" }) {
            let clean = stripControlAndBidi(String(rawLine)).trimmingCharacters(in: .whitespaces)
            let range = NSRange(clean.startIndex..<clean.endIndex, in: clean)
            guard let match = regex.firstMatch(in: clean, range: range),
                  let codeRange = Range(match.range(at: 1), in: clean) else {
                continue
            }
            let codeKey = String(clean[codeRange])
            let version: String?
            if match.range(at: 2).location != NSNotFound,
               let verRange = Range(match.range(at: 2), in: clean) {
                version = String(clean[verRange])
            } else {
                version = nil
            }
            switch codeKey {
            case "port_conflict_gvm":
                if let version = version {
                    return "本机服务端口 18765 已被其他版本的 Gold VM（\(version)）占用，请先完全退出该版本 App 后重新打开"
                }
                return "本机服务端口 18765 已被其他版本的 Gold VM 占用，请先完全退出该版本 App 后重新打开"
            case "port_conflict_other":
                return "本机端口 18765 已被其他进程占用，请释放该端口后按 ⌘R 重连"
            case "symlink_state":
                return "主目录或状态目录包含符号链接，出于安全限制已拒绝启动；请从真实规范路径运行"
            case "state_not_private":
                return "私有状态目录权限异常，已拒绝启动；请检查应用支持目录归属与 0700 权限"
            case "controller_not_ready":
                return "本机服务启动失败，请按 ⌘R 重试；不会关闭网络防护"
            default:
                return nil
            }
        }
        return nil
    }

    private func connect() {
        guard !connecting else { return }
        localToken = nil
        connecting = true; placeholder.isHidden = false; placeholder.stringValue = "正在连接本机管理服务…"
        let script = Bundle.main.resourceURL!.appendingPathComponent("app/bootstrap.py")
        DispatchQueue.global(qos:.userInitiated).async { [weak self] in
            let p = Process(), outPipe = Pipe(), errPipe = Pipe()
            p.executableURL = URL(fileURLWithPath:"/usr/bin/python3"); p.arguments = [script.path,"--emit-url"]
            p.environment = ["HOME":FileManager.default.homeDirectoryForCurrentUser.path,"PATH":"/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin","LANG":"en_US.UTF-8","PYTHONNOUSERSITE":"1","PYTHONDONTWRITEBYTECODE":"1"]
            p.standardOutput = outPipe; p.standardError = errPipe; p.standardInput = FileHandle.nullDevice
            let stateLock = NSLock()
            var timedOut = false
            var result: URL?
            var bootstrapErrorMsg: String?
            do {
                try p.run()
                let watchdog = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
                watchdog.schedule(deadline: .now() + .seconds(15))
                watchdog.setEventHandler {
                    stateLock.lock()
                    timedOut = true
                    stateLock.unlock()
                    if p.isRunning { p.terminate() }
                    DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + .seconds(1)) {
                        if p.isRunning { kill(p.processIdentifier, SIGKILL) }
                    }
                }
                watchdog.resume()
                defer { watchdog.cancel() }

                let drainGroup = DispatchGroup()
                var outData = Data()
                var errData = Data()
                drainGroup.enter()
                DispatchQueue.global(qos: .utility).async {
                    outData = Self.drainBounded(outPipe.fileHandleForReading, maxBytes: 8192)
                    drainGroup.leave()
                }
                drainGroup.enter()
                DispatchQueue.global(qos: .utility).async {
                    errData = Self.drainBounded(errPipe.fileHandleForReading, maxBytes: 8192)
                    drainGroup.leave()
                }
                drainGroup.wait()
                p.waitUntilExit()
                stateLock.lock()
                let didTimeout = timedOut
                stateLock.unlock()
                if !didTimeout, p.terminationStatus == 0,
                   let text = String(data: outData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
                   let url = URL(string: text), url.scheme == "http", url.host == "127.0.0.1", url.port == 18765,
                   url.fragment?.hasPrefix("token=") == true {
                    result = url
                } else if !didTimeout {
                    bootstrapErrorMsg = Self.parseBootstrapErrorMessage(fromStderr: errData)
                }
            } catch { /* No raw process output/credential is logged. */ }
            stateLock.lock()
            let didTimeout = timedOut
            stateLock.unlock()
            DispatchQueue.main.async {
                guard let self = self else { return }; self.connecting = false
                if let url = result {
                    if let frag = url.fragment, frag.hasPrefix("token=") {
                        self.localToken = String(frag.dropFirst("token=".count))
                    }
                    self.web.load(URLRequest(url:url))
                }
                else if didTimeout { self.placeholder.stringValue = "连接本机服务超时（15 秒）。请按 ⌘R 重连；不会关闭网络防护。" }
                else if let msg = bootstrapErrorMsg { self.placeholder.stringValue = msg }
                else { self.placeholder.stringValue = "本机服务未就绪。请查看私有日志，或按 ⌘R 重连；不会关闭网络防护。" }
            }
        }
    }

    func webView(_ webView: WKWebView,didFinish navigation: WKNavigation!) { placeholder.isHidden = true }
    func webView(_ webView: WKWebView,didFailProvisionalNavigation navigation: WKNavigation!,withError error: Error) {
        placeholder.isHidden = false; placeholder.stringValue = "本机界面加载失败，按 ⌘R 重新连接。"
    }
    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        cancelInitialization(); placeholder.isHidden = false; placeholder.stringValue = "页面进程已退出。按 ⌘R 重连；不会重试任何 VM 操作。"
    }
    func webView(_ webView: WKWebView,decidePolicyFor navigationAction: WKNavigationAction,decisionHandler:@escaping(WKNavigationActionPolicy)->Void) {
        guard let u = navigationAction.request.url,u.scheme == "http",u.host == "127.0.0.1",u.port == 18765 else { decisionHandler(.cancel);return }
        decisionHandler(.allow)
    }

    func userContentController(_ userContentController: WKUserContentController,
                               didReceive message: WKScriptMessage,
                               replyHandler: @escaping (Any?, String?) -> Void) {
        guard message.frameInfo.isMainFrame,
              let origin = message.frameInfo.request.url,
              origin.scheme == "http", origin.host == "127.0.0.1", origin.port == 18765 else {
            replyHandler(nil, "请求来源无效"); return
        }
        if message.name == "openGitHubLogin" {
            guard let body = message.body as? [String: Any], body.isEmpty else {
                replyHandler(nil, "请求来源无效"); return
            }
            // Fixed GitHub device-login page only. Never forward the local bearer
            // token, accept an arbitrary destination, or load GitHub in our WebView.
            let opened = NSWorkspace.shared.open(URL(string: "https://github.com/login/device")!)
            replyHandler(opened, nil)
            return
        }
        if message.name == "openExternalCheckout" {
            // Frontend passes ONLY flow_id; native layer fetches the server-validated URL
            // from 127.0.0.1:18765 over a proxy-free, no-redirect ephemeral session and
            // re-verifies strict host + path on the exact URL object before opening.
            guard let body = message.body as? [String: Any],
                  Set(body.keys) == Set(["flow_id"]),
                  let flowId = body["flow_id"] as? String,
                  flowId.range(of: "^[A-Za-z0-9_-]{16,128}$", options: .regularExpression) != nil,
                  let token = self.localToken, !token.isEmpty else {
                replyHandler(nil, "支付会话参数无效"); return
            }
            guard !checkoutOpening else {
                replyHandler(nil, "正在打开收银台，请稍候"); return
            }
            if Date().timeIntervalSince(lastCheckoutOpenAt) < 1.0 {
                replyHandler(nil, "操作过于频繁，请稍候再试"); return
            }
            checkoutOpening = true
            var req = URLRequest(url: URL(string: "http://127.0.0.1:18765/api/addon/checkout-url")!)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
            req.setValue("http://127.0.0.1:18765", forHTTPHeaderField: "Origin")
            req.httpBody = try? JSONSerialization.data(withJSONObject: ["flow_id": flowId])
            let replyBox = replyHandler
            loopbackSession.dataTask(with: req) { [weak self] data, resp, _ in
                DispatchQueue.main.async {
                    self?.checkoutOpening = false
                    guard let http = resp as? HTTPURLResponse, http.statusCode == 200,
                          let data = data, data.count <= 4096,
                          let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                          let raw = obj["checkout_url"] as? String,
                          let targetUrl = Self.validatedCheckoutURL(raw) else {
                        replyBox(nil, "收银台地址未通过官方白名单校验")
                        return
                    }
                    self?.lastCheckoutOpenAt = Date()
                    let opened = NSWorkspace.shared.open(targetUrl)
                    replyBox(opened, nil)
                }
            }.resume()
            return
        }
        if message.name == "pickLicenseFile" {
            guard let body = message.body as? [String: Any], body.isEmpty else {
                replyHandler(nil, "请求参数无效"); return
            }
            guard let token = self.localToken, !token.isEmpty else {
                replyHandler(nil, "本机服务尚未连接，请稍后重试"); return
            }
            guard !sheetPresented, window.attachedSheet == nil else {
                replyHandler(nil, "已有对话框打开，请先完成或关闭当前对话框"); return
            }
            sheetPresented = true
            let panel = NSOpenPanel()
            panel.title = "选择离线许可证文件 (.gvmlic)"
            panel.canChooseFiles = true
            panel.canChooseDirectories = false
            panel.allowsMultipleSelection = false
            panel.treatsFilePackagesAsDirectories = false
            if let licType = UTType(filenameExtension: "gvmlic") {
                panel.allowedContentTypes = [licType]
            }
            let replyBox = replyHandler
            panel.beginSheetModal(for: window) { [weak self] response in
                self?.sheetPresented = false
                guard let self = self, response == .OK, let url = panel.url else {
                    replyBox(nil, nil); return
                }
                if url.pathExtension.lowercased() != "gvmlic" {
                    replyBox(nil, "请选择以 .gvmlic 结尾的离线许可证文件"); return
                }
                // Register path directly with local backend and return ONLY an opaque one-time pick_id
                var req = URLRequest(url: URL(string: "http://127.0.0.1:18765/api/addon/license-pick")!)
                req.httpMethod = "POST"
                req.setValue("application/json", forHTTPHeaderField: "Content-Type")
                req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
                req.setValue("http://127.0.0.1:18765", forHTTPHeaderField: "Origin")
                req.httpBody = try? JSONSerialization.data(withJSONObject: ["path": url.path])
                self.loopbackSession.dataTask(with: req) { data, resp, _ in
                    DispatchQueue.main.async {
                        guard let http = resp as? HTTPURLResponse, http.statusCode == 200,
                              let data = data, data.count <= 4096,
                              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                              let pickId = obj["pick_id"] as? String,
                              !pickId.isEmpty else {
                            replyBox(nil, "所选许可证文件未通过格式校验，请确认选择有效的 .gvmlic 文件")
                            return
                        }
                        replyBox(pickId, nil)
                    }
                }.resume()
            }
            return
        }
        if message.name == "saveYamlTemplate" {
            guard let body = message.body as? [String: Any],
                  Set(body.keys) == Set(["content", "filename"]),
                  let content = body["content"] as? String,
                  let filename = body["filename"] as? String,
                  !content.isEmpty, content.utf8.count <= 262_144,
                  content.unicodeScalars.allSatisfy({ $0 == "\t" || $0 == "\n" || $0 == "\r" || ($0.value >= 0x20 && $0.value != 0x7f) }),
                  !filename.contains(".."),
                  filename.range(of: "^[A-Za-z0-9._-]{1,64}\\.(yaml|yml|json)$", options: .regularExpression) != nil else {
                replyHandler(nil, "模板内容或文件名无效"); return
            }
            guard !sheetPresented, window.attachedSheet == nil else {
                replyHandler(nil, "已有对话框打开，请先完成或关闭当前对话框"); return
            }
            sheetPresented = true
            let panel = NSSavePanel()
            panel.title = "保存节点填写模板"
            panel.nameFieldStringValue = filename
            panel.canCreateDirectories = true
            panel.isExtensionHidden = false
            panel.beginSheetModal(for: window) { [weak self] response in
                self?.sheetPresented = false
                guard response == .OK, let destination = panel.url else {
                    replyHandler(false, nil); return
                }
                do {
                    try Data(content.utf8).write(to: destination, options: .atomic)
                    replyHandler(true, nil)
                } catch {
                    replyHandler(nil, "无法保存模板文件")
                }
            }
            return
        }
        replyHandler(nil, "未知桥接请求")
    }

    private static func validatedCheckoutURL(_ raw: String) -> URL? {
        guard !raw.isEmpty, raw.count <= 512 else { return nil }
        for scalar in raw.unicodeScalars {
            if CharacterSet.whitespacesAndNewlines.contains(scalar)
                || scalar == "\\" || scalar == "%" || scalar == ";" || scalar == "?" || scalar == "#"
                || scalar.value < 0x20 || scalar.value == 0x7f {
                return nil
            }
        }
        guard let comps = URLComponents(string: raw),
              comps.string == raw,
              comps.scheme == "https",
              let host = comps.percentEncodedHost?.lowercased(),
              host == "www.creem.io",
              comps.user == nil,
              comps.password == nil,
              comps.port == nil || comps.port == 443,
              comps.query == nil,
              comps.fragment == nil,
              comps.percentEncodedPath.range(of: "^/checkout/[A-Za-z0-9_]+/[A-Za-z0-9_]+$", options: .regularExpression) != nil,
              let url = comps.url,
              url.absoluteString == raw else {
            return nil
        }
        return url
    }

    private func ownedJSON(_ url: URL) throws -> [String:Any] {
        guard url.resolvingSymlinksInPath().path == url.path else { throw NSError(domain:"PrivatePath",code:1) }
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw NSError(domain:"PrivateFile",code:1) }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0,
              (info.st_mode & S_IFMT) == S_IFREG,
              info.st_nlink == 1,
              info.st_uid == getuid(),
              (info.st_mode & 0o077) == 0,
              info.st_size >= 0,
              info.st_size <= 1_048_576 else { throw NSError(domain:"PrivateFile",code:2) }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 16_384)
        while true {
            let n = Darwin.read(fd, &buffer, buffer.count)
            if n < 0 {
                if errno == EINTR { continue }
                throw NSError(domain:"PrivateFile",code:3)
            }
            if n == 0 { break }
            if data.count + n > 1_048_576 { throw NSError(domain:"PrivateFile",code:4) }
            data.append(contentsOf: buffer[0..<n])
        }
        guard let d = try JSONSerialization.jsonObject(with:data) as? [String:Any] else { throw NSError(domain:"PrivateJSON",code:1) }
        return d
    }

    private func validateManagedVM(_ name: String) throws {
        guard !name.isEmpty,name.count <= 64,name == name.trimmingCharacters(in:.whitespacesAndNewlines),
              !name.hasPrefix("."),!name.hasPrefix("-"),name.unicodeScalars.allSatisfy({CharacterSet.alphanumerics.contains($0) || " _-".unicodeScalars.contains($0)}) else { throw NSError(domain:"VMName",code:1) }
        let state = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/GoldVMManager",isDirectory:true)
        let r = try ownedJSON(state.appendingPathComponent("registry.json"))
        guard let vms = r["vms"] as? [String:[String:Any]],let item = vms[name],let id = item["environment_id"] as? String,
              id.range(of:"^[0-9a-f]{32}$",options:.regularExpression) != nil else { throw NSError(domain:"VMRegistry",code:1) }
        let m = try ownedJSON(state.appendingPathComponent("environments/\(id)/environment.json"))
        guard m["vm_name"] as? String == name,m["setup_active"] as? Bool == true else { throw NSError(domain:"VMEnvironment",code:1) }
    }

    func userContentController(_ userContentController: WKUserContentController,didReceive message: WKScriptMessage) {
        guard message.name == "startGuestInitialization",message.frameInfo.isMainFrame,
              let u = message.frameInfo.request.url,u.scheme == "http",u.host == "127.0.0.1",u.port == 18765,
              let body = message.body as? [String:Any],Set(body.keys) == Set(["vm_id","setup_profile"]),
              let vm = body["vm_id"] as? String,var profileObject = body["setup_profile"] as? [String:Any] else { return }
        guard initialization == nil, !cancellingInitialization else { notice("已有初始化正在运行或停止中，请稍候。");return }
        guard !sheetPresented, window.attachedSheet == nil else { return }
        let keys:Set<String> = ["version","language","country","timezone","location_services","skip_migration","skip_apple_account","share_analytics"]
        guard Set(profileObject.keys) == keys else { notice("初始化模板无效；此桥接不接收密码。");return }
        do {
            try validateManagedVM(vm)
            profileObject["allow_license_agreement"] = false
            let profile = try JSONDecoder().decode(GuestInitializationDriver.Profile.self,from:JSONSerialization.data(withJSONObject:profileObject))
            guard profile.language == "en-US" else { notice("当前自动点击引擎仅支持英语（美国）。其他语言模板可保存，但尚不能宣称自动初始化；未输入任何凭据。");return }
            let accessibility=AXIsProcessTrusted(),screenRecording=CGPreflightScreenCaptureAccess()
            guard accessibility,screenRecording else {
                publish(vm:vm,phase:"permissions",code:accessibility ? "screen_recording_permission_required" : (screenRecording ? "accessibility_permission_required" : "both_permissions_required"))
                permissionNotice();return
            }
            publish(vm:vm,phase:"waiting",code:"native_secure_form_opened")
            secureInitialization(vm:vm,profile:profile)
        } catch { notice("未能验证所选 VM 或模板，未打开凭据表单，也未操作客机。");return }
    }

    @objc private func checkInitializationPermissions() { permissionNotice() }
    private func presentSheet(_ alert: NSAlert, completion: ((NSApplication.ModalResponse) -> Void)? = nil) {
        guard !sheetPresented, window.attachedSheet == nil else { return }
        sheetPresented = true
        alert.beginSheetModal(for: window) { [weak self] response in
            self?.sheetPresented = false
            completion?(response)
        }
    }

    private func permissionNotice() {
        let accessibility=AXIsProcessTrusted(),screenRecording=CGPreflightScreenCaptureAccess()
        let a=NSAlert();a.messageText="Gold VM 管理器 · 当前进程权限自检"
        a.informativeText="辅助功能：\(accessibility ? "已生效" : "未生效")\n屏幕录制：\(screenRecording ? "已生效" : "未生效")\n\n结果来自管理器当前进程自己的系统 API，不使用 DSH／终端的授权代替。未打开密码表单、未操作 VM，也不会修改权限数据库。屏录仅用于客机画面识别，不采集麦克风。"
        if accessibility && screenRecording {a.addButton(withTitle:"知道了");presentSheet(a);return}
        a.addButton(withTitle:"请求屏幕录制授权");a.addButton(withTitle:"打开屏幕录制设置");a.addButton(withTitle:"打开辅助功能设置");a.addButton(withTitle:"取消")
        presentSheet(a){[weak self] response in
            if response == .alertFirstButtonReturn {
                // User-initiated, public TCC request from THIS App. No capture,
                // database edit, permission bypass, or private field access.
                let allowed=CGRequestScreenCaptureAccess()
                DispatchQueue.main.async {
                    self?.notice(allowed ? "屏录请求已获准。请退出并重新打开管理器，然后再自检；VM 不需关闭。" : "屏录尚未生效。请在系统提示／隐私与安全中为当前 Gold VM 管理器本人授权，再重开管理器自检；不要改其他应用权限。")
                }
            } else if response == .alertSecondButtonReturn {NSWorkspace.shared.open(URL(string:"x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture")!)}
            else if response == .alertThirdButtonReturn {NSWorkspace.shared.open(URL(string:"x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility")!)}
        }
    }

    private func secureInitialization(vm: String,profile: GuestInitializationDriver.Profile) {
        let alert = NSAlert();alert.messageText = "自动初始化 \(vm) · 本机安全输入"
        alert.informativeText = "仅用于全新 macOS 首次设置。已有账户或锁屏会停止，不会猜密码。凭据只在本机内存使用，不交给网页、模型、日志或命令行。自动化时请保持这台 VM 在前台且勿操作键鼠；未知页面会停止。当前仅英语美国可自动操作，抵达桌面仍需应用/验收时区等配置。"
        alert.addButton(withTitle:"开始自动初始化");alert.addButton(withTitle:"取消")
        let view = NSView(frame:NSRect(x:0,y:0,width:460,height:255))
        func label(_ text:String,_ y:CGFloat) { let f=NSTextField(labelWithString:text);f.frame=NSRect(x:0,y:y,width:460,height:20);view.addSubview(f) }
        func field(_ f:NSTextField,_ y:CGFloat) { f.frame=NSRect(x:0,y:y,width:460,height:26);view.addSubview(f) }
        let fullname=NSTextField(),username=NSTextField(),password=NSSecureTextField(),confirm=NSSecureTextField()
        fullname.placeholderString="显示名（英文/ASCII）";username.placeholderString="账户短名：小写字母、数字、下划线"
        password.placeholderString="客机密码（本机私密）";confirm.placeholderString="再次输入密码"
        label("账户显示名",230);field(fullname,203);label("本地管理员账户短名",178);field(username,151)
        label("密码与确认（4–128个ASCII字符；建议8位以上）",125);field(password,98);field(confirm,64)
        let terms=NSButton(checkboxWithTitle:"我已阅读并授权同意 macOS 软件许可条款",target:nil,action:nil)
        terms.frame=NSRect(x:0,y:25,width:460,height:25);terms.state = .off;view.addSubview(terms)
        alert.accessoryView=view
        presentSheet(alert) { [weak self] response in
            guard let self=self else{return}
            defer { password.stringValue="";confirm.stringValue="" }
            guard response == .alertFirstButtonReturn else{return}
            guard password.stringValue == confirm.stringValue,!password.stringValue.isEmpty else {
                DispatchQueue.main.async { self.notice("两次密码不一致或为空。未操作客机，请重新打开安全输入。") }; return
            }
            let ascii: (String)->Bool = { !$0.isEmpty && $0.unicodeScalars.allSatisfy{(32...126).contains(Int($0.value))} }
            guard ascii(fullname.stringValue),username.stringValue.range(of:"^[a-z][a-z0-9_]{0,31}$",options:.regularExpression) != nil,
                  ascii(password.stringValue),(4...128).contains(password.stringValue.count),password.stringValue == password.stringValue.trimmingCharacters(in:.whitespacesAndNewlines) else {
                DispatchQueue.main.async { self.notice("当前物理键盘自动化只支持上述 ASCII 名称/密码规则，未操作客机。") }; return
            }
            var chosen = profile;chosen.allow_license_agreement = terms.state == .on
            let secret=GuestInitializationDriver.Credentials(fullname:fullname.stringValue,username:username.stringValue,password:password.stringValue)
            let driver=GuestInitializationDriver();self.credentials=secret;self.initialization=driver
            self.powerActivity=ProcessInfo.processInfo.beginActivity(options:[.userInitiated,.idleDisplaySleepDisabled],reason:"用户请求的 VM 前端初始化")
            self.publish(vm:vm,phase:"starting",code:"local_secure_input_accepted")
            self.prepareVMWindow(vm)
            driver.start(vmName:vm,profile:chosen,credentials:secret,status:{[weak self] phase,code in self?.publish(vm:vm,phase:phase,code:code)},completion:{[weak self] result in
                secret.clear();self?.credentials=nil;self?.initialization=nil
                if let activity=self?.powerActivity {ProcessInfo.processInfo.endActivity(activity);self?.powerActivity=nil}
                self?.publish(vm:vm,phase:"stopped",code:result.code)
                self?.notice("初始化结果：\(result.code)。这不是网络、软件或时区已全部验收的声明；未知/未支持步骤请勿盲点重试。")
            })
        }
    }

    private func prepareVMWindow(_ vm:String) {
        let tartPath=FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Applications/tart.app/Contents/MacOS/tart").path
        let apps=NSWorkspace.shared.runningApplications.filter{$0.executableURL?.path == tartPath}
        let ids=Set(apps.map{Int($0.processIdentifier)})
        let windows=CGWindowListCopyWindowInfo([.optionAll,.excludeDesktopElements],kCGNullWindowID) as? [[String:Any]] ?? []
        let matches=windows.filter{ids.contains($0[kCGWindowOwnerPID as String] as? Int ?? -1) && ($0[kCGWindowName as String] as? String)==vm}
        guard matches.count==1,let pid=matches[0][kCGWindowOwnerPID as String] as? Int,let app=apps.first(where:{Int($0.processIdentifier)==pid}) else{return}
        // The user explicitly requested initialization; place only this VM fully
        // inside one display before the driver snapshots its immutable bounds.
        let root=AXUIElementCreateApplication(pid_t(pid));var raw:CFTypeRef?
        if AXUIElementCopyAttributeValue(root,kAXWindowsAttribute as CFString,&raw) == .success,let list=raw as? [AXUIElement] {
            for w in list {
                var title:CFTypeRef?;AXUIElementCopyAttributeValue(w,kAXTitleAttribute as CFString,&title)
                guard title as? String == vm else{continue}
                let bounds=CGDisplayBounds(CGMainDisplayID());var position=CGPoint(x:bounds.minX+25,y:bounds.minY+65)
                var size=CGSize(width:min(1200,bounds.width-50),height:min(850,bounds.height-110))
                if let p=AXValueCreate(.cgPoint,&position){_=AXUIElementSetAttributeValue(w,kAXPositionAttribute as CFString,p)}
                if let s=AXValueCreate(.cgSize,&size){_=AXUIElementSetAttributeValue(w,kAXSizeAttribute as CFString,s)}
            }
        }
        app.unhide();_=app.activate(options:[.activateAllWindows])
    }

    private func publish(vm:String,phase:String,code:String) {
        web.callAsyncJavaScript(
            "window.dispatchEvent(new CustomEvent('gold-initialization-status', { detail: { vm: vm, phase: phase, code: code } }));",
            arguments: ["vm": vm, "phase": phase, "code": code],
            in: nil,
            in: .page,
            completionHandler: nil
        )
    }
    private func notice(_ text:String) { let a=NSAlert();a.messageText="Gold VM Manager";a.informativeText=text;a.addButton(withTitle:"知道了");presentSheet(a) }
    private func cancelInitializationAsync() -> Task<Void, Never> {
        let previous = teardownTask
        let driver = initialization
        let secret = credentials
        let activity = powerActivity
        initialization = nil
        credentials = nil
        powerActivity = nil
        secret?.clear()
        if let activity { ProcessInfo.processInfo.endActivity(activity) }
        teardownGeneration &+= 1
        let gen = teardownGeneration
        cancellingInitialization = true
        let next = Task { @MainActor [weak self] in
            await previous?.value
            if let driver {
                await driver.cancelAndWait()
            }
            guard let self, self.teardownGeneration == gen else { return }
            self.teardownTask = nil
            self.cancellingInitialization = false
        }
        teardownTask = next
        return next
    }
    @objc func cancelInitialization() { _ = cancelInitializationAsync() }
    @objc func reloadInterface() {
        let waitTask = cancelInitializationAsync()
        Task { @MainActor [weak self] in
            await waitTask.value
            self?.connect()
        }
    }
    func applicationWillTerminate(_ notification:Notification) { cancelInitialization() }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender:NSApplication)->Bool { true }
    func applicationShouldHandleReopen(_ sender:NSApplication,hasVisibleWindows flag:Bool)->Bool { window.makeKeyAndOrderFront(nil);return true }
}

@main
struct GoldManagerApp {
    @MainActor static func main() {
        let app=NSApplication.shared,delegate=Delegate();app.delegate=delegate;app.setActivationPolicy(.regular)
        withExtendedLifetime(delegate){app.run()}
    }
}
