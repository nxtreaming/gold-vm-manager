using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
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

        if (args.Any(a => string.Equals(a, "--browser", StringComparison.OrdinalIgnoreCase)))
        {
            LaunchInDefaultBrowser();
            return;
        }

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

    internal static async Task<(Uri? url, string errorMessage)> StartAndResolveControllerUrlAsync()
    {
        var (pythonExe, bootstrapPath, appDir) = ResolveBundledPaths();
        if (!File.Exists(pythonExe))
        {
            return (null, "未找到内置 Python 运行时（python\\python.exe），请重新安装官方安装包。");
        }
        if (!File.Exists(bootstrapPath))
        {
            return (null, "未找到内置管理脚本（app\\bootstrap.py），请检查安装包完整性。");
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
                return (null, "无法启动本机管理控制器进程。");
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
                return (null, "连接本机管理服务超时（20 秒）。");
            }

            string stdout = await stdoutTask.ConfigureAwait(false);
            string stderr = await stderrTask.ConfigureAwait(false);

            if (proc.ExitCode != 0)
            {
                string msg = string.IsNullOrWhiteSpace(stderr)
                    ? "本机管理服务未能就绪，请检查状态目录中的 controller.log。"
                    : stderr.Trim();
                return (null, msg);
            }

            string line = stdout.Trim();
            if (!Uri.TryCreate(line, UriKind.Absolute, out Uri? uri)
                || uri.Scheme != "http"
                || uri.Host != "127.0.0.1"
                || uri.Port != ControllerPort
                || string.IsNullOrEmpty(uri.Fragment)
                || !uri.Fragment.StartsWith("#token=", StringComparison.Ordinal))
            {
                return (null, "本机管理服务返回了无效的连接地址，已拒绝加载。");
            }

            return (uri, string.Empty);
        }
        catch (Exception ex)
        {
            return (null, $"无法启动本机管理服务：{ex.Message}");
        }
    }

    internal static void LaunchInDefaultBrowser()
    {
        var (url, err) = StartAndResolveControllerUrlAsync().GetAwaiter().GetResult();
        if (url is null)
        {
            MessageBox.Show(err, "Gold VM Manager", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }
        try
        {
            Process.Start(new ProcessStartInfo(url.AbsoluteUri) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            MessageBox.Show($"无法打开默认浏览器：{ex.Message}", "Gold VM Manager", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    internal static bool IsAllowedExternalUrl(Uri uri)
    {
        if (uri.Scheme != "https") return false;
        if (!string.Equals(uri.Host, "github.com", StringComparison.OrdinalIgnoreCase)) return false;
        string path = uri.AbsolutePath;
        return string.Equals(path, "/login/device", StringComparison.OrdinalIgnoreCase)
            || path.StartsWith("/login/device/", StringComparison.OrdinalIgnoreCase)
            || string.Equals(path, "/wbw20000/gold-vm-manager", StringComparison.OrdinalIgnoreCase)
            || path.StartsWith("/wbw20000/gold-vm-manager/", StringComparison.OrdinalIgnoreCase);
    }

    internal static bool IsLocalControllerUrl(Uri uri)
    {
        return uri.Scheme == "http"
            && uri.Host == "127.0.0.1"
            && uri.Port == ControllerPort;
    }
}

internal sealed class MainWindow : Form
{
    internal const string WindowTitle = "Gold VM Manager · 本机虚拟机与共享目录";

    private readonly WebView2 _webView;
    private readonly TextBox _statusText;
    private readonly Button _retryButton;
    private readonly Button _browserFallbackButton;
    private readonly Panel _overlayPanel;
    private bool _connecting;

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

        _browserFallbackButton = new Button
        {
            Text = "改用默认浏览器打开",
            AutoSize = true,
            Padding = new Padding(12, 6, 12, 6),
            Visible = false,
        };
        _browserFallbackButton.Click += (_, _) =>
        {
            Program.LaunchInDefaultBrowser();
            Close();
        };

        buttonBar.Controls.Add(_retryButton);
        buttonBar.Controls.Add(_browserFallbackButton);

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
        _browserFallbackButton.Visible = false;
        _statusText.Text = "正在连接本机管理服务…";
        _overlayPanel.Visible = true;
        _webView.Visible = false;

        try
        {
            var (url, err) = await Program.StartAndResolveControllerUrlAsync();
            if (url is null)
            {
                ShowFailure(err, allowBrowserFallback: false);
                return;
            }

            await EnsureWebViewInitializedAsync();
            _webView.Source = url;
            _overlayPanel.Visible = false;
            _webView.Visible = true;
        }
        catch (WebView2RuntimeNotFoundException)
        {
            ShowFailure(
                "当前系统未检测到 Microsoft Edge WebView2 运行时。\n可点击下方按钮立即改用默认浏览器打开，或安装 WebView2 运行时后重开。",
                allowBrowserFallback: true);
        }
        catch (Exception ex)
        {
            ShowFailure($"初始化桌面窗口失败：{ex.Message}", allowBrowserFallback: true);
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

    private void ShowFailure(string message, bool allowBrowserFallback)
    {
        _statusText.Text = message.Replace("\r\n", "\n").Replace("\n", "\r\n");
        _statusText.SelectionStart = 0;
        _statusText.SelectionLength = 0;
        _retryButton.Visible = true;
        _browserFallbackButton.Visible = allowBrowserFallback;
        _overlayPanel.Visible = true;
        _webView.Visible = false;
    }
}
