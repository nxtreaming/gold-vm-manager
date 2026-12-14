using System.Diagnostics;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace GoldVMManager;

internal static class Program
{
    private const int ControllerPort = 18765;

    private static readonly string[] AllowedChildEnvVars =
    {
        "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT",
        "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "LOCALAPPDATA", "APPDATA",
        "TEMP", "TMP", "PROGRAMFILES", "PROGRAMFILES(X86)",
        "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE",
    };

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr FindWindow(string? lpClassName, string lpWindowName);

    [DllImport("user32.dll")]
    private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    [STAThread]
    private static void Main(string[] args)
    {
        ApplicationConfiguration.Initialize();

        string userSid = WindowsIdentity.GetCurrent().User?.Value ?? "current";
        string mutexName = $@"Local\GoldVMManager_SingleInstance_{userSid}";
        using var singleInstance = new Mutex(true, mutexName, out bool createdNew);
        if (!createdNew)
        {
            FocusExistingWindow();
            return;
        }

        Application.Run(new MainWindow());
    }

    private static void FocusExistingWindow()
    {
        IntPtr hwnd = FindWindow(null, MainWindow.WindowTitle);
        if (hwnd != IntPtr.Zero)
        {
            ShowWindow(hwnd, 9); // SW_RESTORE
            SetForegroundWindow(hwnd);
        }
    }

    internal static (string pythonExe, string bootstrapPath, string appDir) ResolveBundledPaths()
    {
        string baseDir = AppContext.BaseDirectory;
        string appDir = Path.Combine(baseDir, "app");
        string bootstrap = Path.Combine(appDir, "bootstrap.py");
        string bundledPython = Path.Combine(baseDir, "python", "python.exe");

#if DEBUG
        if (!File.Exists(bootstrap))
        {
            string? probe = baseDir;
            for (int i = 0; i < 6 && probe is not null; i++)
            {
                string cand = Path.Combine(probe, "bootstrap.py");
                if (File.Exists(cand))
                {
                    appDir = probe;
                    bootstrap = cand;
                    break;
                }
                probe = Directory.GetParent(probe)?.FullName;
            }
        }
        string pythonExe = File.Exists(bundledPython) ? bundledPython : "python.exe";
        return (pythonExe, bootstrap, appDir);
#else
        // Release builds fail closed: never search upward parent directories or PATH for Python/bootstrap.
        return (bundledPython, bootstrap, appDir);
#endif
    }

    internal static async Task<(Uri? url, string token, string nativeNonce, string errorMessage)> StartAndResolveControllerUrlAsync()
    {
        var (pythonExe, bootstrapPath, appDir) = ResolveBundledPaths();
        if (!File.Exists(pythonExe))
        {
            return (null, string.Empty, string.Empty, "未找到内置 Python 运行时（python\\python.exe），请重新安装官方安装包。");
        }
        if (!File.Exists(bootstrapPath))
        {
            return (null, string.Empty, string.Empty, "未找到内置管理脚本（app\\bootstrap.py），请检查安装包完整性。");
        }

        var psi = new ProcessStartInfo
        {
            FileName = pythonExe,
            WorkingDirectory = appDir,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        // Isolate Python from user/system PYTHON* env vars (-E -s -B) and sanitize environment.
        psi.ArgumentList.Add("-E");
        psi.ArgumentList.Add("-s");
        psi.ArgumentList.Add("-B");
        psi.ArgumentList.Add(bootstrapPath);
        psi.ArgumentList.Add("--emit-url");
        psi.ArgumentList.Add("--emit-native-nonce");

        psi.Environment.Clear();
        foreach (string key in AllowedChildEnvVars)
        {
            string? val = Environment.GetEnvironmentVariable(key);
            if (val is not null)
            {
                psi.Environment[key] = val;
            }
        }
        string sysRoot = Environment.GetEnvironmentVariable("SYSTEMROOT") ?? @"C:\Windows";
        psi.Environment["PATH"] = $@"{sysRoot}\System32;{sysRoot}";
        psi.Environment["PYTHONNOUSERSITE"] = "1";
        psi.Environment["PYTHONDONTWRITEBYTECODE"] = "1";
        psi.Environment["PYTHONUTF8"] = "1";
        string? accelOverride = Environment.GetEnvironmentVariable("GVM_WINDOWS_ACCEL");
        if (string.Equals(accelOverride?.Trim(), "tcg", StringComparison.OrdinalIgnoreCase))
        {
            psi.Environment["GVM_WINDOWS_ACCEL"] = "tcg";
        }

        try
        {
            using var proc = Process.Start(psi);
            if (proc is null)
            {
                return (null, string.Empty, string.Empty, "无法启动本机管理控制器进程。");
            }

            // Read stdout and stderr concurrently with a real 20s timeout (no pipe deadlock!).
            Task<string> stdoutTask = proc.StandardOutput.ReadToEndAsync();
            Task<string> stderrTask = proc.StandardError.ReadToEndAsync();

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            try
            {
                await proc.WaitForExitAsync(cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return (null, string.Empty, string.Empty, "连接本机管理服务超时（20 秒）。");
            }

            string stdout = await stdoutTask.ConfigureAwait(false);
            string stderr = await stderrTask.ConfigureAwait(false);

            if (proc.ExitCode != 0)
            {
                string msg = string.IsNullOrWhiteSpace(stderr)
                    ? "本机管理服务未能就绪，请检查状态目录中的 controller.log。"
                    : stderr.Trim();
                return (null, string.Empty, string.Empty, msg);
            }

            string[] lines = stdout.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries);
            string line = lines.Length > 0 ? lines[0].Trim() : string.Empty;
            if (!Uri.TryCreate(line, UriKind.Absolute, out Uri? uri)
                || uri.Scheme != "http"
                || uri.Host != "127.0.0.1"
                || uri.Port != ControllerPort
                || string.IsNullOrEmpty(uri.Fragment)
                || !uri.Fragment.StartsWith("#token=", StringComparison.Ordinal))
            {
                return (null, string.Empty, string.Empty, "本机管理服务返回了无效的连接地址，已拒绝加载。");
            }

            string token = uri.Fragment.Substring("#token=".Length).Trim();
            if (string.IsNullOrEmpty(token))
            {
                return (null, string.Empty, string.Empty, "本机管理服务返回的会话令牌无效。");
            }

            string nativeNonce = string.Empty;
            for (int i = 1; i < lines.Length; i++)
            {
                string extra = lines[i].Trim();
                if (extra.StartsWith("NATIVE_NONCE=", StringComparison.Ordinal))
                {
                    nativeNonce = extra.Substring("NATIVE_NONCE=".Length).Trim();
                    break;
                }
            }

            return (uri, token, nativeNonce, string.Empty);
        }
        catch (Exception ex)
        {
            return (null, string.Empty, string.Empty, $"无法启动本机管理服务：{ex.Message}");
        }
    }

    private static readonly Regex CreemCheckoutPathRegex = new(@"^/checkout/[A-Za-z0-9_]+/[A-Za-z0-9_]+$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    internal static readonly Regex FlowIdRegex = new(@"^[A-Za-z0-9_-]{16,128}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    internal static readonly Regex CallbackIdRegex = new(@"^[A-Za-z0-9_-]{1,64}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly HashSet<string> AllowedSitePaths = new(StringComparer.Ordinal)
    {
        "/", "/privacy.html", "/terms.html", "/refund.html", "/manual.html", "/SHA256SUMS.txt",
    };

    internal static bool ValidateCreemCheckoutUrl(string? raw)
    {
        if (string.IsNullOrEmpty(raw) || raw.Length > 512) return false;
        foreach (char ch in raw)
        {
            if (char.IsWhiteSpace(ch) || ch == '\\' || ch < 32 || ch == 127 || ch is ';' or '?' or '#' or '%')
            {
                return false;
            }
        }
        if (!Uri.TryCreate(raw, UriKind.Absolute, out Uri? uri)) return false;
        if (uri.Scheme != "https") return false;
        if (!string.IsNullOrEmpty(uri.UserInfo) || !uri.IsDefaultPort) return false;
        if (!string.Equals(uri.Host, "www.creem.io", StringComparison.OrdinalIgnoreCase)) return false;
        if (!string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment)) return false;
        if (!CreemCheckoutPathRegex.IsMatch(uri.AbsolutePath)) return false;
        return string.Equals(uri.AbsoluteUri, raw, StringComparison.Ordinal);
    }

    internal static bool IsAllowedExternalUrl(Uri uri)
    {
        if (uri.Scheme != "https") return false;
        if (!string.IsNullOrEmpty(uri.UserInfo) || !uri.IsDefaultPort) return false;
        string path = uri.AbsolutePath;
        if (string.Equals(uri.Host, "github.com", StringComparison.OrdinalIgnoreCase))
        {
            return string.Equals(path, "/login/device", StringComparison.OrdinalIgnoreCase)
                || path.StartsWith("/login/device/", StringComparison.OrdinalIgnoreCase)
                || string.Equals(path, "/wbw20000/gold-vm-manager", StringComparison.OrdinalIgnoreCase)
                || path.StartsWith("/wbw20000/gold-vm-manager/", StringComparison.OrdinalIgnoreCase);
        }
        if (string.Equals(uri.Host, "goldvmmanager.com", StringComparison.OrdinalIgnoreCase))
        {
            return string.IsNullOrEmpty(uri.Query)
                && string.IsNullOrEmpty(uri.Fragment)
                && AllowedSitePaths.Contains(path);
        }
        return false;
    }

    internal static bool IsLocalControllerUrl(Uri uri)
    {
        return uri.Scheme == "http"
            && uri.Host == "127.0.0.1"
            && uri.Port == ControllerPort;
    }

    internal static string ControllerOrigin => $"http://127.0.0.1:{ControllerPort}";
}

internal sealed class MainWindow : Form
{
    internal const string WindowTitle = "Gold VM Manager · 本机虚拟机与共享目录";

    private readonly WebView2 _webView;
    private readonly TextBox _statusText;
    private readonly Button _retryButton;
    private readonly Panel _overlayPanel;
    private bool _connecting;
    private string _controllerToken = string.Empty;
    private string _nativeNonce = string.Empty;
    private bool _checkoutOpening;
    private DateTimeOffset _lastCheckoutAt = DateTimeOffset.MinValue;
    private bool _pickerOpen;

    private static readonly HttpClient LoopbackHttp = new(new HttpClientHandler
    {
        UseProxy = false,
        AllowAutoRedirect = false,
        UseCookies = false,
    })
    {
        Timeout = TimeSpan.FromSeconds(10),
    };

    public MainWindow()
    {
        Text = WindowTitle;
        Width = 1280;
        Height = 860;
        MinimumSize = new Size(900, 650);
        StartPosition = FormStartPosition.CenterScreen;
        KeyPreview = true;

        _webView = new WebView2
        {
            Dock = DockStyle.Fill,
            Visible = false,
        };

        _overlayPanel = new Panel
        {
            Dock = DockStyle.Fill,
            BackColor = Color.FromArgb(247, 247, 248),
        };

        _statusText = new TextBox
        {
            Text = "正在连接本机管理服务…",
            Font = new Font("Segoe UI", 11F, FontStyle.Regular),
            ForeColor = Color.FromArgb(30, 30, 34),
            BackColor = Color.FromArgb(247, 247, 248),
            BorderStyle = BorderStyle.None,
            ReadOnly = true,
            Multiline = true,
            WordWrap = true,
            ScrollBars = ScrollBars.Vertical,
            TextAlign = HorizontalAlignment.Center,
            Dock = DockStyle.Fill,
            Margin = new Padding(48, 48, 48, 12),
        };

        var buttonBar = new FlowLayoutPanel
        {
            FlowDirection = FlowDirection.LeftToRight,
            AutoSize = true,
            Anchor = AnchorStyles.Top,
            Padding = new Padding(0, 12, 0, 0),
        };

        _retryButton = new Button
        {
            Text = "重新连接",
            AutoSize = true,
            Padding = new Padding(12, 6, 12, 6),
            Visible = false,
        };
        _retryButton.Click += async (_, _) => await ConnectAsync();

        buttonBar.Controls.Add(_retryButton);

        var centerWrapper = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 2,
        };
        centerWrapper.RowStyles.Add(new RowStyle(SizeType.Percent, 65));
        centerWrapper.RowStyles.Add(new RowStyle(SizeType.Percent, 35));
        centerWrapper.Controls.Add(_statusText, 0, 0);
        buttonBar.Anchor = AnchorStyles.Top;
        centerWrapper.Controls.Add(buttonBar, 0, 1);
        _overlayPanel.Controls.Add(centerWrapper);

        Controls.Add(_webView);
        Controls.Add(_overlayPanel);

        Shown += async (_, _) => await ConnectAsync();
        KeyDown += async (_, e) =>
        {
            if (e.Control && e.KeyCode == Keys.R)
            {
                e.Handled = true;
                await ConnectAsync();
            }
            else if (e.Control && e.KeyCode == Keys.W)
            {
                e.Handled = true;
                Close();
            }
        };
    }

    private async Task ConnectAsync()
    {
        if (_connecting) return;
        _connecting = true;
        _retryButton.Visible = false;
        _statusText.Text = "正在连接本机管理服务…";
        _overlayPanel.Visible = true;
        _webView.Visible = false;

        try
        {
            var (url, token, nativeNonce, err) = await Program.StartAndResolveControllerUrlAsync();
            if (url is null)
            {
                ShowFailure(err);
                return;
            }

            _controllerToken = token;
            _nativeNonce = nativeNonce;
            await EnsureWebViewInitializedAsync();
            _webView.Source = url;
            _overlayPanel.Visible = false;
            _webView.Visible = true;
        }
        catch (WebView2RuntimeNotFoundException)
        {
            ShowFailure(
                "当前系统未检测到 Microsoft Edge WebView2 运行时。\n请从微软官网安装 Evergreen WebView2 Runtime 后点击「重新连接」（为防止本机令牌进入浏览器历史，不再回退至外部浏览器）。");
        }
        catch (Exception ex)
        {
            ShowFailure($"初始化桌面窗口失败：{ex.Message}");
        }
        finally
        {
            _connecting = false;
        }
    }

    private async Task EnsureWebViewInitializedAsync()
    {
        if (_webView.CoreWebView2 is not null)
        {
            return;
        }

        string userDataFolder = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "GoldVMManager",
            "webview2");
        Directory.CreateDirectory(userDataFolder);

        // Disable all proxy servers in WebView2: the shell only loads 127.0.0.1:18765,
        // so host proxy software (e.g. Clash) can never intercept or log the Bearer token.
        var options = new CoreWebView2EnvironmentOptions("--no-proxy-server");
        CoreWebView2Environment env = await CoreWebView2Environment.CreateAsync(null, userDataFolder, options);
        await _webView.EnsureCoreWebView2Async(env);

        CoreWebView2 core = _webView.CoreWebView2
            ?? throw new InvalidOperationException("CoreWebView2 initialization did not complete.");
        core.Settings.AreDevToolsEnabled = false;
        core.Settings.IsStatusBarEnabled = false;
        core.Settings.AreDefaultContextMenusEnabled = false;
        core.Settings.AreDefaultScriptDialogsEnabled = true;
        core.Settings.IsWebMessageEnabled = true;

        core.WebMessageReceived += async (_, args) =>
        {
            await HandleWebMessageAsync(core, args);
        };

        // Deny all browser hardware/storage permissions and cancel unexpected downloads.
        core.PermissionRequested += (_, args) =>
        {
            args.State = CoreWebView2PermissionState.Deny;
        };
        core.DownloadStarting += (_, args) =>
        {
            args.Cancel = true;
        };

        core.NavigationStarting += (_, args) =>
        {
            if (!Uri.TryCreate(args.Uri, UriKind.Absolute, out Uri? target))
            {
                args.Cancel = true;
                return;
            }
            if (target.Scheme is "file" or "data" or "javascript")
            {
                args.Cancel = true;
                return;
            }
            if (Program.IsLocalControllerUrl(target))
            {
                return;
            }
            args.Cancel = true;
            if (Program.IsAllowedExternalUrl(target))
            {
                try { Process.Start(new ProcessStartInfo(target.AbsoluteUri) { UseShellExecute = true }); } catch { }
            }
        };

        core.NewWindowRequested += (_, args) =>
        {
            args.Handled = true;
            if (Uri.TryCreate(args.Uri, UriKind.Absolute, out Uri? target) && Program.IsAllowedExternalUrl(target))
            {
                try { Process.Start(new ProcessStartInfo(target.AbsoluteUri) { UseShellExecute = true }); } catch { }
            }
        };
    }

    private async Task<JsonDocument?> PostLocalControllerJsonAsync(string route, object bodyObj, bool includeNativeNonce)
    {
        if (string.IsNullOrEmpty(_controllerToken)) return null;
        string jsonBody = JsonSerializer.Serialize(bodyObj);
        using var req = new HttpRequestMessage(HttpMethod.Post, Program.ControllerOrigin + route);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _controllerToken);
        req.Headers.TryAddWithoutValidation("Origin", Program.ControllerOrigin);
        if (includeNativeNonce && !string.IsNullOrEmpty(_nativeNonce))
        {
            req.Headers.TryAddWithoutValidation("X-Gold-Native-Nonce", _nativeNonce);
        }
        req.Content = new StringContent(jsonBody, Encoding.UTF8, "application/json");
        using HttpResponseMessage resp = await LoopbackHttp.SendAsync(req, HttpCompletionOption.ResponseHeadersRead);
        using Stream stream = await resp.Content.ReadAsStreamAsync();
        using var ms = new MemoryStream();
        byte[] buf = new byte[1024];
        int total = 0;
        while (true)
        {
            int n = await stream.ReadAsync(buf.AsMemory(0, buf.Length));
            if (n <= 0) break;
            total += n;
            if (total > 4096) return null;
            ms.Write(buf, 0, n);
        }
        if (!resp.IsSuccessStatusCode) return null;
        return JsonDocument.Parse(ms.ToArray());
    }

    private async Task HandleWebMessageAsync(CoreWebView2 core, CoreWebView2WebMessageReceivedEventArgs args)
    {
        if (!Uri.TryCreate(args.Source, UriKind.Absolute, out Uri? src) || !Program.IsLocalControllerUrl(src))
        {
            return;
        }
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(args.WebMessageAsJson);
        }
        catch (JsonException)
        {
            return;
        }
        using (doc)
        {
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return;
            var keys = new HashSet<string>(StringComparer.Ordinal);
            foreach (JsonProperty prop in doc.RootElement.EnumerateObject())
            {
                keys.Add(prop.Name);
            }
            if (!doc.RootElement.TryGetProperty("type", out JsonElement typeEl) || typeEl.ValueKind != JsonValueKind.String)
            {
                return;
            }
            string? msgType = typeEl.GetString();

            if (msgType == "openExternalCheckout")
            {
                if (!keys.SetEquals(new[] { "type", "flow_id" })) return;
                if (!doc.RootElement.TryGetProperty("flow_id", out JsonElement fidEl) || fidEl.ValueKind != JsonValueKind.String) return;
                string flowId = fidEl.GetString() ?? string.Empty;
                if (!Program.FlowIdRegex.IsMatch(flowId)) return;
                DateTimeOffset now = DateTimeOffset.UtcNow;
                if (_checkoutOpening || (now - _lastCheckoutAt).TotalSeconds < 1.0) return;
                _checkoutOpening = true;
                _lastCheckoutAt = now;
                try
                {
                    using JsonDocument? respDoc = await PostLocalControllerJsonAsync("/api/addon/checkout-url", new { flow_id = flowId }, includeNativeNonce: false);
                    if (respDoc is not null
                        && respDoc.RootElement.TryGetProperty("checkout_url", out JsonElement urlEl)
                        && urlEl.ValueKind == JsonValueKind.String)
                    {
                        string rawUrl = urlEl.GetString() ?? string.Empty;
                        if (Program.ValidateCreemCheckoutUrl(rawUrl))
                        {
                            Process.Start(new ProcessStartInfo(rawUrl) { UseShellExecute = true });
                        }
                    }
                }
                catch { }
                finally
                {
                    _checkoutOpening = false;
                }
                return;
            }

            if (msgType == "pickLicenseFile")
            {
                if (!keys.SetEquals(new[] { "type", "callback_id" })) return;
                if (!doc.RootElement.TryGetProperty("callback_id", out JsonElement cbEl) || cbEl.ValueKind != JsonValueKind.String) return;
                string callbackId = cbEl.GetString() ?? string.Empty;
                if (!Program.CallbackIdRegex.IsMatch(callbackId)) return;
                if (_pickerOpen)
                {
                    core.PostWebMessageAsJson(JsonSerializer.Serialize(new { type = "pickLicenseResult", callback_id = callbackId, cancelled = true }));
                    return;
                }
                _pickerOpen = true;
                try
                {
                    using var dlg = new OpenFileDialog
                    {
                        Title = "选择 GoldVMManager-Mailbox 许可证文件",
                        Filter = "GoldVMManager License (*.gvmlic)|*.gvmlic",
                        DereferenceLinks = false,
                        CheckFileExists = true,
                        Multiselect = false,
                    };
                    DialogResult dr = dlg.ShowDialog(this);
                    if (dr != DialogResult.OK || string.IsNullOrWhiteSpace(dlg.FileName))
                    {
                        core.PostWebMessageAsJson(JsonSerializer.Serialize(new { type = "pickLicenseResult", callback_id = callbackId, cancelled = true }));
                        return;
                    }
                    using JsonDocument? respDoc = await PostLocalControllerJsonAsync("/api/addon/license-pick", new { path = dlg.FileName }, includeNativeNonce: true);
                    if (respDoc is not null
                        && respDoc.RootElement.TryGetProperty("pick_id", out JsonElement pickEl)
                        && pickEl.ValueKind == JsonValueKind.String)
                    {
                        core.PostWebMessageAsJson(JsonSerializer.Serialize(new { type = "pickLicenseResult", callback_id = callbackId, pick_id = pickEl.GetString() }));
                    }
                    else
                    {
                        core.PostWebMessageAsJson(JsonSerializer.Serialize(new { type = "pickLicenseResult", callback_id = callbackId, error = "无法读取或校验所选的 .gvmlic 许可证文件" }));
                    }
                }
                catch
                {
                    core.PostWebMessageAsJson(JsonSerializer.Serialize(new { type = "pickLicenseResult", callback_id = callbackId, error = "许可证选择器发生异常" }));
                }
                finally
                {
                    _pickerOpen = false;
                }
            }
        }
    }

    private void ShowFailure(string message)
    {
        _statusText.Text = message.Replace("\r\n", "\n").Replace("\n", "\r\n");
        _statusText.SelectionStart = 0;
        _statusText.SelectionLength = 0;
        _retryButton.Visible = true;
        _overlayPanel.Visible = true;
        _webView.Visible = false;
    }
}
