; Inno Setup 6 installer script for NativeWarden on Windows. Compiled by ..\package.ps1,
; which passes the version, target architecture, staged build directory, and output name:
;
;   ISCC /DAppVersion=1.2.0 /DArch=x64 /DSourceDir=... /DOutputDir=... /DOutputName=... NativeWarden.iss
;
; plus five /DRuntime... defines specifying the required Windows App Runtime version and download.
;
; Installs per-user into the current user's local programs folder without requiring
; administrator privileges or modifying machine-wide settings. User data (logged-in account
; and settings) lives in a separate directory and is preserved on uninstall; log out inside
; the app to remove local vault data.
;
; NativeWarden depends on the Windows App Runtime rather than bundling it. Most Windows 11
; PCs already have a compatible version installed; if not, EnsureRuntime downloads
; Microsoft's official installer, verifies its SHA-256 digest, and runs it per-user before
; copying app files. ..\package.ps1 supplies the target runtime details from the SDK
; packages and runtime.psd1.

#ifndef AppVersion
  #error AppVersion is required. Run this script via ..\package.ps1.
#endif
#ifndef Arch
  #error Arch is required (x64 or arm64).
#endif
#ifndef SourceDir
  #error SourceDir is required (path to the staged app directory).
#endif
#ifndef RuntimePackage
  #error RuntimePackage is required (Windows App Runtime package family name).
#endif
#ifndef RuntimeMinVersion
  #error RuntimeMinVersion is required (minimum four-part runtime version).
#endif
#ifndef RuntimeRelease
  #error RuntimeRelease is required (Windows App Runtime release label).
#endif
#ifndef RuntimeUrl
  #error RuntimeUrl is required (download URL for Microsoft's runtime installer).
#endif
#ifndef RuntimeSha256
  #error RuntimeSha256 is required (expected SHA-256 digest of the runtime installer).
#endif
#ifndef OutputDir
  #define OutputDir "."
#endif
#ifndef OutputName
  #define OutputName "NativeWarden-" + AppVersion + "-windows-" + Arch + "-setup"
#endif

[Setup]
; Stable installer identity across upgrades. Never change this GUID.
AppId={{6F0B8A51-6B2B-4E0E-9C55-3D0B6E4E7F21}
AppName=NativeWarden
AppVersion={#AppVersion}
AppVerName=NativeWarden {#AppVersion}
AppPublisher=the nativewarden contributors
AppPublisherURL=https://github.com/hronro/nativewarden
AppSupportURL=https://github.com/hronro/nativewarden/issues
AppUpdatesURL=https://github.com/hronro/nativewarden/releases
AppCopyright=Copyright (C) 2026 the nativewarden contributors
VersionInfoVersion={#AppVersion}.0
VersionInfoDescription=NativeWarden Setup
VersionInfoProductName=NativeWarden
VersionInfoProductTextVersion={#AppVersion}

; Per-user install without elevation; {autopf} resolves to the user's local Programs folder.
PrivilegesRequired=lowest
DefaultDirName={autopf}\NativeWarden
DisableProgramGroupPage=yes
DisableDirPage=auto
DisableReadyPage=yes
UsePreviousAppDir=yes

#if Arch == "arm64"
ArchitecturesAllowed=arm64
ArchitecturesInstallIn64BitMode=arm64
#else
; ARM64 PCs can run the x64 build under emulation, though a native ARM64 installer is also provided.
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
#endif
MinVersion=10.0.17763

OutputDir={#OutputDir}
OutputBaseFilename={#OutputName}
SetupIconFile=..\..\icons\windows\NativeWarden.ico
UninstallDisplayIcon={app}\NativeWarden.exe
UninstallDisplayName=NativeWarden
; Use Inno Setup's default modern wizard imagery; the app icon appears on the title bar and executable.
WizardStyle=modern
Compression=lzma2/max
SolidCompression=yes
; Shut down running instances via --quit in [Code] below, since the app may be minimized to the system tray with no open window.
CloseApplications=no
; Broadcast environment changes so new terminals pick up PATH updates for `nw`.
ChangesEnvironment=yes

[Tasks]
; The `nw` CLI lives in its own `bin` subdirectory so adding it to PATH doesn't expose internal app binaries.
Name: "path"; Description: "{cm:TaskPathDescription}"; GroupDescription: "{cm:TaskPathGroup}"

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
#ifdef HasZhHans
Name: "chinesesimplified"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"
#endif

[CustomMessages]
english.TaskPathDescription=Add the nw command to PATH
english.TaskPathGroup=Command-line tool:
english.RuntimeTitle=Windows App Runtime
english.RuntimeSubtitle=NativeWarden requires the Windows App Runtime, which is not yet installed on this PC.
english.RuntimeDownloading=Downloading Windows App Runtime from Microsoft (about 125 MB)...
english.RuntimeDownloadFailed=NativeWarden requires the Windows App Runtime %1, which could not be downloaded from Microsoft:
english.RuntimeDownloadFailedHint=Download and install it manually from %1, then run this installer again.
english.RuntimeInstalling=Installing Windows App Runtime...
english.RuntimeInstallFailed=Could not install the Windows App Runtime required by NativeWarden: %1
english.RuntimeInstallExitCode=Could not install the Windows App Runtime required by NativeWarden: Microsoft's installer exited with code %1.
#ifdef HasZhHans
chinesesimplified.TaskPathDescription=将 nw 命令添加到 PATH
chinesesimplified.TaskPathGroup=命令行工具：
chinesesimplified.RuntimeTitle=Windows App Runtime
chinesesimplified.RuntimeSubtitle=NativeWarden 需要 Windows App Runtime，但此电脑尚未安装。
chinesesimplified.RuntimeDownloading=正在从 Microsoft 下载 Windows App Runtime（约 125 MB）…
chinesesimplified.RuntimeDownloadFailed=NativeWarden 需要 Windows App Runtime %1，但无法从 Microsoft 下载：
chinesesimplified.RuntimeDownloadFailedHint=请手动从 %1 下载并安装，然后重新运行此安装程序。
chinesesimplified.RuntimeInstalling=正在安装 Windows App Runtime…
chinesesimplified.RuntimeInstallFailed=无法安装 NativeWarden 所需的 Windows App Runtime：%1
chinesesimplified.RuntimeInstallExitCode=无法安装 NativeWarden 所需的 Windows App Runtime：Microsoft 安装程序退出代码为 %1。
#endif

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{autoprograms}\NativeWarden"; Filename: "{app}\NativeWarden.exe"

[Registry]
; Clean up browser native messaging host registry keys on uninstall so browsers aren't left
; pointing at a deleted binary. The app creates these keys at runtime when browser integration
; is enabled (see core\crates\nw-agent\src\browsers.rs); Setup never creates them itself.
; If another copy of NativeWarden is installed elsewhere, it re-registers on next launch.
Root: HKCU; Subkey: "Software\Google\Chrome\NativeMessagingHosts\app.nativewarden"; Flags: dontcreatekey uninsdeletekey
Root: HKCU; Subkey: "Software\Chromium\NativeMessagingHosts\app.nativewarden"; Flags: dontcreatekey uninsdeletekey
Root: HKCU; Subkey: "Software\Microsoft\Edge\NativeMessagingHosts\app.nativewarden"; Flags: dontcreatekey uninsdeletekey
Root: HKCU; Subkey: "Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\app.nativewarden"; Flags: dontcreatekey uninsdeletekey
Root: HKCU; Subkey: "Software\Vivaldi\NativeMessagingHosts\app.nativewarden"; Flags: dontcreatekey uninsdeletekey
Root: HKCU; Subkey: "Software\Mozilla\NativeMessagingHosts\app.nativewarden"; Flags: dontcreatekey uninsdeletekey

[Run]
Filename: "{app}\NativeWarden.exe"; Description: "{cm:LaunchProgram,NativeWarden}"; Flags: nowait postinstall skipifsilent
; The app's updater runs this installer silently with /RELAUNCH=1, after which the app starts again.
Filename: "{app}\NativeWarden.exe"; Flags: nowait; Check: WantsRelaunch

[Code]
// Checks whether `FileName` is currently executing by testing for an exclusive lock.
function IsRunningFrom(const FileName: String): Boolean;
var
  Stream: TFileStream;
begin
  Result := False;
  try
    Stream := TFileStream.Create(FileName, fmOpenReadWrite or fmShareExclusive);
    Stream.Free;
  except
    Result := True;
  end;
end;

// Whether the app's updater asked for the app to be started again once installed.
function WantsRelaunch: Boolean;
begin
  Result := ExpandConstant('{param:RELAUNCH|0}') = '1';
end;

// Waits up to 15 seconds for `FileName` to stop running.
procedure WaitUntilFree(const FileName: String);
var
  Waited: Integer;
begin
  Waited := 0;
  while (Waited < 15000) and IsRunningFrom(FileName) do
  begin
    Sleep(250);
    Waited := Waited + 250;
  end;
end;

// Gracefully terminates any running instance of this installation (including one running
// in the system tray with no window) via `--quit`, and an `nw` agent started from it via
// `nw agent stop`, then waits for both executables to unlock.
procedure EndTheApp(const Folder: String);
var
  Exe: String;
  Cli: String;
  ResultCode: Integer;
begin
  Exe := Folder + '\NativeWarden.exe';
  Cli := Folder + '\bin\nw.exe';
  if FileExists(Exe) then
  begin
    Exec(Exe, '--quit', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    WaitUntilFree(Exe);
  end;
  if FileExists(Cli) and IsRunningFrom(Cli) then
  begin
    Exec(Cli, 'agent stop', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    WaitUntilFree(Cli);
  end;
end;

// Progress page displayed while downloading and installing the Windows App Runtime if needed.
var
  RuntimePage: TOutputProgressWizardPage;

procedure InitializeWizard;
begin
  RuntimePage := CreateOutputProgressPage(CustomMessage('RuntimeTitle'),
    CustomMessage('RuntimeSubtitle'));
end;

// Checks whether a compatible Windows App Runtime framework package is installed for this
// user and architecture. Windows releases older than Windows 11 22H2 (build 22621) also
// require the DDLM package for unpackaged apps; 22H2 and newer handle this built-in.
function HasRuntime: Boolean;
var
  ResultCode: Integer;
  Ask: String;
begin
  Ask := '$min = [version]''{#RuntimeMinVersion}''; ' +
    '$has = { param($name) [bool](Get-AppxPackage -Name $name | Where-Object { $_.Architecture -eq ''{#Arch}'' -and [version]$_.Version -ge $min }) }; ' +
    'if ((& $has ''{#RuntimePackage}'') -and ([Environment]::OSVersion.Version.Build -ge 22621 -or (& $has ''Microsoft.WinAppRuntime.DDLM.*''))) { exit 0 } else { exit 1 }';
  Result := Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' + Ask + '"',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
end;

// Ensures the required Windows App Runtime is installed before copying app files. If missing,
// downloads Microsoft's official installer, verifies its SHA-256 digest, and runs it quietly.
// Returns an empty string on success or an error message to abort installation.
function EnsureRuntime: String;
var
  ResultCode: Integer;
  Fetched: String;
begin
  Result := '';
  if HasRuntime then
    exit;
  RuntimePage.SetText(CustomMessage('RuntimeDownloading'), '');
  RuntimePage.SetProgress(0, 0);
  RuntimePage.Show;
  try
    try
      DownloadTemporaryFile('{#RuntimeUrl}', 'WindowsAppRuntimeInstall.exe', '{#RuntimeSha256}', nil);
    except
      Result := FmtMessage(CustomMessage('RuntimeDownloadFailed'), ['{#RuntimeRelease}']) + #13#10#13#10 +
        GetExceptionMessage + #13#10#13#10 +
        FmtMessage(CustomMessage('RuntimeDownloadFailedHint'), ['{#RuntimeUrl}']);
      exit;
    end;
    RuntimePage.SetText(CustomMessage('RuntimeInstalling'), '');
    Fetched := ExpandConstant('{tmp}\WindowsAppRuntimeInstall.exe');
    if not Exec(Fetched, '--quiet', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
      Result := FmtMessage(CustomMessage('RuntimeInstallFailed'), [SysErrorMessage(ResultCode)])
    else if ResultCode <> 0 then
      Result := FmtMessage(CustomMessage('RuntimeInstallExitCode'), [IntToStr(ResultCode)]);
  finally
    RuntimePage.Hide;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  // Install the runtime before stopping any running app, so a failure leaves the existing install intact.
  Result := EnsureRuntime;
  if Result = '' then
    EndTheApp(ExpandConstant('{app}'));
end;

// Removes the user's Run and StartupApproved registry entries on uninstall if they point to
// this installation directory, without disturbing entries belonging to another copy.
procedure ForgetStartingWithWindows(const Folder: String);
var
  Command: String;
begin
  if RegQueryStringValue(HKEY_CURRENT_USER, 'Software\Microsoft\Windows\CurrentVersion\Run', 'NativeWarden', Command)
    and (Pos(Lowercase(Folder + '\NativeWarden.exe'), Lowercase(Command)) > 0) then
  begin
    RegDeleteValue(HKEY_CURRENT_USER, 'Software\Microsoft\Windows\CurrentVersion\Run', 'NativeWarden');
    RegDeleteValue(HKEY_CURRENT_USER, 'Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run', 'NativeWarden');
  end;
end;

// Adds or removes `Folder` in the current user's semicolon-delimited PATH environment variable
// without altering any other entries.
const
  EnvironmentKey = 'Environment';

function WithoutFolder(const Folders, Folder: String): String;
var
  Rest, One: String;
  At: Integer;
begin
  Result := '';
  Rest := Folders;
  while Rest <> '' do
  begin
    At := Pos(';', Rest);
    if At = 0 then
    begin
      One := Rest;
      Rest := '';
    end
    else
    begin
      One := Copy(Rest, 1, At - 1);
      Rest := Copy(Rest, At + 1, Length(Rest));
    end;
    if (One <> '') and (CompareText(RemoveBackslashUnlessRoot(One), RemoveBackslashUnlessRoot(Folder)) <> 0) then
    begin
      if Result <> '' then
        Result := Result + ';';
      Result := Result + One;
    end;
  end;
end;

procedure SetOnPath(const Folder: String; const IsOn: Boolean);
var
  Folders, Changed: String;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, EnvironmentKey, 'Path', Folders) then
    Folders := '';
  Changed := WithoutFolder(Folders, Folder);
  if IsOn then
  begin
    if Changed <> '' then
      Changed := Changed + ';';
    Changed := Changed + Folder;
  end;
  if Changed <> Folders then
    RegWriteExpandStringValue(HKEY_CURRENT_USER, EnvironmentKey, 'Path', Changed);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  // Update PATH to match the current install choice, removing it if unchecked on reinstall.
  if CurStep = ssPostInstall then
    SetOnPath(ExpandConstant('{app}\bin'), WizardIsTaskSelected('path'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    EndTheApp(ExpandConstant('{app}'));
    ForgetStartingWithWindows(ExpandConstant('{app}'));
    SetOnPath(ExpandConstant('{app}\bin'), False);
  end;
end;
