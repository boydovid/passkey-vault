; Inno Setup script for Passkey Vault — per-user Windows installer.
;
; Build (from the repo root, after `cargo build --release`):
;   & "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\windows.iss
;
; CI overrides the version with /DMyAppVersion=<tag without the leading v>.

#define MyAppName "Passkey Vault"
#define MyAppExeName "passkey-vault.exe"
#ifndef MyAppVersion
  #define MyAppVersion "0.1.1"
#endif
#define MyAppPublisher "boydovid"
#define MyAppURL "https://github.com/boydovid/passkey-vault"

[Setup]
; AppId uniquely identifies this app for upgrade/uninstall matching.
; Never change it once shipped, or upgrades will orphan the old install.
AppId={{14218829-4FA4-41FA-8C5A-98D02691ECBD}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}/releases

; Per-user install, no admin: the in-app self-updater swaps the .exe in
; place (std::env::current_exe), so the install dir must stay user-writable.
DefaultDirName={localappdata}\Programs\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
; No elevation overrides: an elevated install would leave files owned by the
; admin account and break the self-updater for the standard user.

OutputDir=..\target\installer
OutputBaseFilename=PasskeyVault-{#MyAppVersion}-Setup
SetupIconFile=..\assets\app-icon.ico
UninstallDisplayName={#MyAppName} {#MyAppVersion}
UninstallDisplayIcon={app}\{#MyAppExeName}
LicenseFile=..\LICENSE

; The Rust binary is x86_64 (PE32+); block 32-bit/ARM installs outright.
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

; Ask Windows to close a running instance before replacing files.
CloseApplications=yes

WizardStyle=modern
ShowLanguageDialog=no

; Version info stamped onto Setup.exe itself (Explorer details pane).
VersionInfoVersion={#MyAppVersion}
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription={#MyAppName} Setup
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion={#MyAppVersion}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\target\release\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; Sweep anything left in the app dir (e.g. old .exe.<ext> files renamed by
; the self-updater) so uninstall leaves no orphans behind.
Type: filesandordirs; Name: "{app}"