# CyberTron app for Mac and Windows

A small window on the console's dashboard, plus the things a web page cannot do: install the
protection service on this computer (`agent/install.sh` / `install.ps1`, bundled) and remove it.
All screens come from the console, so new dashboard features need no new app.

| | Mac | Windows |
|---|---|---|
| Code | `mac/main.swift` (WKWebView) | `windows/Program.cs` (WebView2) |
| File | `CyberTron.dmg`, macOS 12+, Apple silicon and Intel | `CyberTron-Setup.exe`, Windows 10/11 x64 |
| Install | drag to Applications, open, Add a device, Protect this computer | run it, open, Add a device, Protect this computer |
| Uninstall | menu CyberTron, Uninstall CyberTron… | Settings, Apps, Installed apps, CyberTron |

Uninstalling stops the service, deletes its files and marks the computer as removed on the console. On
a Mac, dragging the app to the Trash removes only the window: use the menu.

If "Protect this computer" fails, the reason is in `/var/log/cybertron-agent.log.setup` (Mac) or
`C:\Program Files\CyberTron Desktop\setup.log` (Windows).

**Google sign-in** happens in the normal browser (Google refuses embedded windows). The browser returns
through a `cybertron://sso` link with a one-time code. See `docs/CONTRACT.md`, "Google sign-in".

## Build
The console's address is fixed at build time and is the only site the app shows. For your own console:

```bash
CONSOLE_URL=https://console.example.com desktop/mac/build.sh
```
```powershell
dotnet publish desktop/windows -c Release -o desktop/windows/out -p:ConsoleUrl=https://console.example.com
iscc /DVersion=1.0.0 desktop/windows/setup.iss
```
Both land in `desktop/dist/`. `.github/workflows/desktop.yml` builds and tests them on every change and,
on `main`, replaces the files of the `desktop` pre-release. Point `DESKTOP_APP_URL` at that folder
(`deploy/.env.example`) and "Add a device" offers the downloads. Raise `VERSION` for a new version.

## Known limits
- Not signed: people must choose "Open Anyway" (Mac) or "Run anyway" (Windows) once. Fixing that needs a
  paid Apple Developer account and a Windows code-signing certificate.
- The app does not update itself (the protection service does). Warnings do not appear as system
  notifications; emails and the open window show them.
