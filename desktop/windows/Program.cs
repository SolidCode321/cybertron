// CyberTron for Windows: a window on the dashboard, plus installing the protection service on
// this PC (asks for administrator rights). Removing it is the app's normal uninstaller (setup.iss).
// The console address is fixed at build time (ConsoleUrl) and is the only site shown.
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

static class Program
{
    internal static readonly Uri Console = new Uri(Assembly.GetExecutingAssembly()
        .GetCustomAttributes<AssemblyMetadataAttribute>().First(a => a.Key == "ConsoleUrl").Value!);
    internal static readonly string Base = Console.GetLeftPart(UriPartial.Authority);
    internal static readonly string Installer = Path.Combine(AppContext.BaseDirectory, "install.ps1");

    [STAThread]
    static int Main(string[] args)
    {
        if (args.Contains("--self-test")) return SelfTest() ? 0 : 1; // run by CI
        // setup.iss uses this name to ask for the app to be closed before (un)installing.
        using var mutex = new Mutex(true, "CyberTronDesktop", out var first);
        if (!first) { Forward(args.FirstOrDefault() ?? ""); return 0; }
        Application.EnableVisualStyles();
        Application.Run(new MainForm());
        return 0;
    }

    // One pipe per Windows session, so two signed-in people do not reach each other's window.
    internal static readonly string PipeName = "CyberTronDesktop-" + Process.GetCurrentProcess().SessionId;

    [DllImport("user32.dll")] static extern bool AllowSetForegroundWindow(int processId);

    /// Already open: bring that window forward and pass on the cybertron:// link, if any.
    static void Forward(string link)
    {
        AllowSetForegroundWindow(-1);
        try
        {
            using var pipe = new NamedPipeClientStream(".", PipeName, PipeDirection.Out);
            pipe.Connect(3000);
            using var w = new StreamWriter(pipe);
            w.Write(link);
        }
        catch (Exception e) when (e is IOException or TimeoutException or UnauthorizedAccessException) { /* closing */ }
    }

    /// The browser hands a Google sign-in back as cybertron://sso?code=… (or error=…).
    internal static string? SsoResult(string? link)
    {
        var m = Regex.Match(link ?? "", @"\Acybertron://sso/?\?((code|error)=[A-Za-z0-9_-]{1,128})\z");
        return m.Success ? m.Groups[1].Value : null;
    }

    internal static bool IsConsole(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var u) && u.GetLeftPart(UriPartial.Authority) == Base;

    internal static bool ValidToken(string? s) => s != null && Regex.IsMatch(s, @"\Acte_[A-Za-z0-9_-]{8,128}\z");

    static bool SelfTest() =>
        ValidToken("cte_abcDEF123-_x") && !ValidToken("cte_abcdefgh\" -Uninstall") && !ValidToken("cte_abcdefgh\n")
        && IsConsole(Base + "/#/home") && !IsConsole("https://evil.example/") && !IsConsole(Base + "@evil.example/")
        && SsoResult("cybertron://sso?code=aB-_9") == "code=aB-_9" && SsoResult("cybertron://sso/?error=x") == "error=x"
        && SsoResult("cybertron://sso?code=a'b") == null && SsoResult("https://sso?code=ab") == null
        && File.Exists(Installer);
}

sealed class MainForm : Form
{
    readonly WebView2 web = new WebView2 { Dock = DockStyle.Fill };
    bool busy;

    public MainForm()
    {
        Text = "CyberTron";
        Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(1120, 780);
        MinimumSize = new Size(400, 500);
        StartPosition = FormStartPosition.CenterScreen;
        Controls.Add(web);
        Load += async (_, _) => await Start();
    }

    async Task Start()
    {
        try
        {
            var data = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CyberTron");
            await web.EnsureCoreWebView2Async(await CoreWebView2Environment.CreateAsync(null, data));
        }
        catch (WebView2RuntimeNotFoundException)
        {
            // Part of Windows 11 and up-to-date Windows 10; the dashboard works in any browser too.
            MessageBox.Show(this, "This PC is missing Microsoft Edge WebView2, so CyberTron will open in your browser instead.", "CyberTron");
            OpenOutside(Program.Base + "/#/home");
            Close();
            return;
        }
        var core = web.CoreWebView2;
        core.Settings.AreDevToolsEnabled = false;
        core.Settings.IsStatusBarEnabled = false;
        core.NavigationStarting += (_, e) =>
        {
            if (Program.IsConsole(e.Uri) || e.Uri.StartsWith("data:text/html") || e.Uri == "about:blank") return;
            e.Cancel = true;
            OpenOutside(e.Uri);
        };
        core.NewWindowRequested += (_, e) => { e.Handled = true; OpenOutside(e.Uri); };
        core.WebMessageReceived += OnMessage;
        core.NavigationCompleted += (_, e) =>
        {
            if (!e.IsSuccess && e.WebErrorStatus != CoreWebView2WebErrorStatus.OperationCanceled
                && e.WebErrorStatus != CoreWebView2WebErrorStatus.ConnectionAborted) ShowOffline();
        };
        // The dashboard shows "Protect this computer" when it finds this object.
        await core.AddScriptToExecuteOnDocumentCreatedAsync(
            "window.cybertronApp = { platform: 'windows', protected: " + (IsProtected() ? "true" : "false")
            + ", install: (token) => window.chrome.webview.postMessage(token) };");
        core.Navigate(Program.Base + "/#/home");
        _ = Listen();
    }

    /// Links and "open again" from later starts of the app (see Program.Forward).
    async Task Listen()
    {
        while (!IsDisposed)
        {
            try
            {
                using var pipe = new NamedPipeServerStream(Program.PipeName, PipeDirection.In, 1,
                    PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
                await pipe.WaitForConnectionAsync();
                var buffer = new byte[512]; // longer than any valid link
                int length = 0, n;
                while (length < buffer.Length && (n = await pipe.ReadAsync(buffer, length, buffer.Length - length)) > 0) length += n;
                if (IsDisposed) return;
                if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
                Activate();
                // Any page can open such a link; the dashboard only accepts a code that matches its own secret.
                var result = Program.SsoResult(System.Text.Encoding.UTF8.GetString(buffer, 0, length));
                if (result != null && Program.IsConsole(web.Source?.ToString()))
                    await web.CoreWebView2.ExecuteScriptAsync(
                        "window.dispatchEvent(new CustomEvent('cybertron-sso', { detail: '" + result + "' }))");
            }
            catch (IOException) { await Task.Delay(1000); }
        }
    }

    // The running agent, not its files: a setup that failed halfway leaves files behind.
    static bool IsProtected() => Process.GetProcessesByName("cybertron-agent").Length > 0;

    void ShowOffline() => web.CoreWebView2.NavigateToString(
        "<meta charset=utf-8><meta name=color-scheme content='light dark'>"
        + "<body style='font:16px Segoe UI;display:grid;place-content:center;height:90vh;text-align:center'>"
        + "<h1 style='font-size:22px'>Can’t reach CyberTron</h1>"
        + "<p>Check your internet connection." + (IsProtected() ? " This computer stays protected in the meantime." : "") + "</p>"
        + "<p><a href='" + Program.Base + "/#/home'>Try again</a></p>");

    async void OnMessage(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        string? token = null;
        try { token = e.TryGetWebMessageAsString(); } catch (ArgumentException) { /* not a string */ }
        if (busy || !Program.IsConsole(e.Source) || !Program.ValidToken(token)) return;
        busy = true;
        // The page can miss an earlier "ok"; installing again would add this computer twice.
        var outcome = await Task.Run(() => IsProtected() ? "ok" : Install(token!));
        busy = false;
        await web.CoreWebView2.ExecuteScriptAsync(
            "window.dispatchEvent(new CustomEvent('cybertron-install', { detail: '" + outcome + "' }))");
    }

    static string Install(string token)
    {
        // cmd only for the log: an elevated process cannot be redirected from here.
        var psi = new ProcessStartInfo("cmd.exe",
            $"/d /s /c \"powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"{Program.Installer}\""
            + $" -Console {Program.Base} -Token {token} > \"{Path.Combine(AppContext.BaseDirectory, "setup.log")}\" 2>&1\"")
        { UseShellExecute = true, Verb = "runas", WindowStyle = ProcessWindowStyle.Hidden };
        try
        {
            using var p = Process.Start(psi)!;
            p.WaitForExit();
            return p.ExitCode == 0 ? "ok" : "failed";
        }
        catch (Win32Exception ex) { return ex.NativeErrorCode == 1223 ? "cancelled" : "failed"; } // 1223: "No" at the prompt
    }

    static void OpenOutside(string url)
    {
        if (Uri.TryCreate(url, UriKind.Absolute, out var u) && (u.Scheme is "https" or "http" or "mailto"))
            Process.Start(new ProcessStartInfo(u.AbsoluteUri) { UseShellExecute = true });
    }
}
