; Inno Setup 6 per-user installer for Gold VM Manager (Windows x64, WebView2 + Debian QEMU)
; Installs to %LOCALAPPDATA%\Programs\Gold VM Manager (no UAC admin required).
; Preserves user VM disks under %LOCALAPPDATA%\GoldVMManager on upgrade and uninstall.

#define MyAppName "Gold VM Manager"
#ifndef MyAppVersion
#define MyAppVersion "1.7.20"
#endif
; Release build number (independent of the three-part MyAppVersion); must equal bootstrap.BUILD_NUMBER.
#ifndef MyAppBuildNumber
#define MyAppBuildNumber "36"
#endif
#ifndef MyAppSourceDir
#define MyAppSourceDir "..\dist\GoldVMManager"
#endif
#define MyAppPublisher "Gold VM Manager"
#define MyAppExeName "GoldVMManager.exe"

[Setup]
AppId={{8E9A7B2C-4F1D-4A3E-B6C5-1D2E3F4A5B6C}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
VersionInfoVersion={#MyAppVersion}.{#MyAppBuildNumber}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\Programs\{#MyAppName}
DefaultGroupName={#MyAppName}
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
OutputBaseFilename=Gold-VM-Manager-{#MyAppVersion}-win64-setup
CloseApplications=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional icons:"

[Files]
Source: "{#MyAppSourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch {#MyAppName}"; Flags: nowait postinstall skipifsilent
