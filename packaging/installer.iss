; Inno Setup script — builds CyberOfficerSetup.exe from the PyInstaller onedir output.
; Compile:  ISCC packaging\installer.iss   (after build_windows.bat has produced dist\CyberOfficer\)
;
; Design choices for NON-TECHNICAL employees:
;   - Per-user install (PrivilegesRequired=lowest) → installs to %LOCALAPPDATA%, so it
;     needs NO admin rights. Employees without local-admin can still install it.
;   - Autostart via the HKCU Run key (per-user, no admin) → guards from every login.
;   - Launches immediately after install so they see it working at once.

#define MyApp      "CyberOfficer"
#define MyExe      "CyberOfficer.exe"
#define MyVersion  "1.0.0"
#define MyPublisher "Karma Staff"

[Setup]
AppId={{B7E3B0E2-9C7A-4F1E-9E1A-CY8EROFFICER01}}
AppName={#MyApp}
AppVersion={#MyVersion}
AppPublisher={#MyPublisher}
DefaultDirName={localappdata}\Programs\{#MyApp}
DefaultGroupName={#MyApp}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=CyberOfficerSetup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
; SignTool=...   ; ← add later when you buy a code-signing cert for public release

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "autostart"; Description: "Start CyberOfficer automatically when I log in (recommended)"; GroupDescription: "Background protection:"

[Files]
; Copy the entire PyInstaller onedir output into the install folder.
Source: "..\dist\{#MyApp}\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{group}\{#MyApp}";            Filename: "{app}\{#MyExe}"
Name: "{commondesktop}\{#MyApp}";    Filename: "{app}\{#MyExe}"; Tasks: not autostart

[Registry]
; Per-user autostart — no admin needed. Removed automatically on uninstall.
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; \
  ValueType: string; ValueName: "{#MyApp}"; ValueData: """{app}\{#MyExe}"""; \
  Flags: uninsdeletevalue; Tasks: autostart

[Run]
; Open the app right after install so the dashboard's first-run setup appears.
Filename: "{app}\{#MyExe}"; Description: "Launch CyberOfficer now"; \
  Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{localappdata}\{#MyApp}"   ; user data dir (db, certs, quarantine)
