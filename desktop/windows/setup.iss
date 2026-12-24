; Builds desktop\dist\CyberTron-Setup.exe with Inno Setup 6 (preinstalled on GitHub's Windows runners):
;   dotnet publish desktop\windows -c Release -o desktop\windows\out
;   iscc /DVersion=1.0.0 desktop\windows\setup.iss
; shortcut: unsigned, so SmartScreen asks people to choose "Run anyway". Add SignTool here
; when the project has a code-signing certificate.
[Setup]
AppId={{7C1D5B0E-5B57-4D53-9B0C-2E4F0C8A61D7}
AppName=CyberTron
AppVersion={#Version}
AppPublisher=CyberTron
; Not "CyberTron": that folder belongs to the protection service and is deleted with it.
DefaultDirName={autopf}\CyberTron Desktop
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
AppMutex=CyberTronDesktop
SetupIconFile=..\icon.ico
UninstallDisplayIcon={app}\CyberTron.exe
OutputDir=..\dist
OutputBaseFilename=CyberTron-Setup
WizardStyle=modern

[Files]
Source: "out\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{autoprograms}\CyberTron"; Filename: "{app}\CyberTron.exe"

; The browser returns to the app with a cybertron:// link after signing in with Google.
[Registry]
Root: HKLM; Subkey: "Software\Classes\cybertron"; ValueType: string; ValueData: "URL:CyberTron"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\Classes\cybertron"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: HKLM; Subkey: "Software\Classes\cybertron\shell\open\command"; ValueType: string; ValueData: """{app}\CyberTron.exe"" ""%1"""

[Run]
Filename: "{app}\CyberTron.exe"; Description: "Open CyberTron"; Flags: postinstall nowait skipifsilent

[UninstallRun]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\install.ps1"" -Uninstall"; Flags: runhidden; RunOnceId: "RemoveService"
; Saved sign-ins of everyone on this PC: {localappdata} is only the approving administrator's.
; rd, because it removes a link inside such a folder instead of following it.
Filename: "{cmd}"; Parameters: "/d /c for /d %u in (""%PUBLIC%\..\*"") do rd /s /q ""%u\AppData\Local\CyberTron"""; Flags: runhidden; RunOnceId: "RemoveSignIns"

[UninstallDelete]
Type: files; Name: "{app}\setup.log"
