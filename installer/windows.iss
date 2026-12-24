; Inno Setup script for Passkey Vault — per-user Windows installer.
;
; Build (from the repo root, after `cargo build --release`):
;   & "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\windows.iss
;
; CI overrides the version with /DMyAppVersion=<tag without the leading v>.

#define MyAppName "Passkey Vault"
#define MyAppExeName "passkey-vault.exe"
#ifndef MyAppVersion
  #define MyAppVersion "1.2.2"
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

; Per-user install, no admin: the in-app self-updater downloads this very
; Setup.exe and re-runs it with /VERYSILENT, so every upgrade flows through
; this script and the uninstall entry can never drift out of date.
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

; Ask Windows (Restart Manager) to close a running instance before replacing
; files — the safety net for manual upgrade runs. The in-app self-updater
; always exits before spawning Setup.exe, so silent upgrades never hit this.
CloseApplications=yes

WizardStyle=modern
ShowLanguageDialog=no
Compression=lzma2/ultra64
SolidCompression=yes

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
; Silent self-upgrades set a relaunch flag; pick it up here so the upgraded
; app starts again on its own.
Filename: "{app}\{#MyAppExeName}"; Flags: nowait postinstall; Check: NeedsRelaunch

[Code]
{ The in-app self-updater drops this flag before spawning Setup.exe; the
  Run entry above consumes it to relaunch the app after a silent upgrade. }
function NeedsRelaunch: Boolean;
var
  FlagPath: String;
begin
  FlagPath := AddBackslash(GetEnv('LOCALAPPDATA')) + 'Passkey Vault\relaunch.flag';
  Result := FileExists(FlagPath);
  if Result then
    DeleteFile(FlagPath);
end;

[UninstallDelete]
; Sweep anything left in the app dir so uninstall leaves no orphans behind.
Type: filesandordirs; Name: "{app}"