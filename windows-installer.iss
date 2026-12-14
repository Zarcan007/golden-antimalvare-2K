#define MyAppName "Golden AntiMalvare 2K"
#define MyAppVersion "0.8.0"
#define MyAppExeName "golden-antimalvare-2k.exe"

[Setup]
AppId={{E5CCB444-154E-4C71-8928-DF202B640972}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
DefaultDirName={autopf}\Golden AntiMalvare 2K
DefaultGroupName={#MyAppName}
OutputDir=dist
OutputBaseFilename=GoldenAntiMalvare2KSetup
Compression=lzma
SolidCompression=yes
WizardStyle=modern
Uninstallable=yes

[Files]
Source: "dist\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch {#MyAppName}"; Flags: nowait postinstall skipifsilent
