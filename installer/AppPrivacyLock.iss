; AppPrivacyLock Inno Setup 6 Script
; Build via: iscc /DAppVersion=1.1.1 /DSourceExe="..\publish-scd\AppPrivacyLock.exe" installer\AppPrivacyLock.iss

#ifndef AppVersion
  #define AppVersion "1.2.21"
#endif

#ifndef SourceExe
  #define SourceExe "..\bin\SingleFile\AppPrivacyLock.exe"
#endif

#ifndef SourceReader
  #define SourceReader "..\bin\SingleFile\AppPrivacyLock-BrowserReader.exe"
#endif

#ifndef OutputDir
  #define OutputDir "..\release-assets"
#endif

[Setup]
AppId={{8F5E39C2-4D2A-4B9E-9A71-3C1E7F0B2D84}
AppName=AppPrivacyLock (应用界面隐私锁)
AppVersion={#AppVersion}
AppVerName=AppPrivacyLock {#AppVersion}
AppPublisher=tyejuan
AppPublisherURL=https://github.com/tyejuan/AppPrivacyLock
AppSupportURL=https://github.com/tyejuan/AppPrivacyLock/issues
AppUpdatesURL=https://github.com/tyejuan/AppPrivacyLock/releases
DefaultDirName={autopf}\AppPrivacyLock
DefaultGroupName=AppPrivacyLock
DisableProgramGroupPage=yes
LicenseFile=..\LICENSE
SetupIconFile=..\Assets\app.ico
UninstallDisplayIcon={app}\AppPrivacyLock.exe
UninstallDisplayName=AppPrivacyLock (应用界面隐私锁)
OutputDir={#OutputDir}
OutputBaseFilename=AppPrivacyLock-Setup-win-x64
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
MinVersion=10.0.19041
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式 (Create a desktop shortcut)"; GroupDescription: "附加任务 (Additional tasks):"
Name: "installservice"; Description: "安装并启动 SYSTEM 后台守护服务 — 开机自启、防普通用户强杀、ProgramData 三级加密备份 (Install SYSTEM Guardian Service)"; GroupDescription: "安全与守护 (Security & Protection):"

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; DestName: "AppPrivacyLock.exe"; Flags: ignoreversion
Source: "{#SourceReader}"; DestDir: "{app}"; DestName: "AppPrivacyLock-BrowserReader.exe"; Flags: ignoreversion
Source: "..\browser-extension\*"; DestDir: "{app}\browser-extension"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\应用界面隐私锁 (AppPrivacyLock)"; Filename: "{app}\AppPrivacyLock.exe"
Name: "{group}\卸载应用界面隐私锁 (Uninstall)"; Filename: "{uninstallexe}"
Name: "{autodesktop}\应用界面隐私锁"; Filename: "{app}\AppPrivacyLock.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\AppPrivacyLock.exe"; Parameters: "--install-service"; StatusMsg: "正在注册并启动 SYSTEM 守护服务..."; Flags: runhidden waituntilterminated; Tasks: installservice
Filename: "{app}\AppPrivacyLock.exe"; Description: "立即启动应用界面隐私锁 (Launch AppPrivacyLock)"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\AppPrivacyLock.exe"; Parameters: "--uninstall-service"; RunOnceId: "UninstallGuardianSvc"; Flags: runhidden waituntilterminated
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""AppPrivacyLock_AutoStart"" /F"; RunOnceId: "RemoveAutoStartTask"; Flags: runhidden waituntilterminated

[Code]
type
  TGuardianStatus = record
    ServiceType, CurrentState, ControlsAccepted, Win32ExitCode,
      ServiceSpecificExitCode, CheckPoint, WaitHint: Cardinal;
  end;

function OpenSCManager(Machine, Database: THandle; Access: Cardinal): THandle;
  external 'OpenSCManagerW@advapi32.dll stdcall';
function OpenService(Manager: THandle; Name: String; Access: Cardinal): THandle;
  external 'OpenServiceW@advapi32.dll stdcall';
function QueryServiceStatus(Service: THandle; var Status: TGuardianStatus): Boolean;
  external 'QueryServiceStatus@advapi32.dll stdcall';
function CloseServiceHandle(Handle: THandle): Boolean;
  external 'CloseServiceHandle@advapi32.dll stdcall';

var
  RestoreGuardian: Boolean;

function GuardianState(): Cardinal;
var
  Manager, Service: THandle;
  Status: TGuardianStatus;
begin
  Result := 0;
  Manager := OpenSCManager(0, 0, 1);
  if Manager = 0 then Exit;
  try
    Service := OpenService(Manager, 'AppPrivacyLockSvc', 4);
    if Service = 0 then Exit;
    try
      if QueryServiceStatus(Service, Status) then Result := Status.CurrentState;
    finally
      CloseServiceHandle(Service);
    end;
  finally
    CloseServiceHandle(Manager);
  end;
end;

procedure RestoreExistingGuardian();
var
  ResultCode: Integer;
begin
  if not RestoreGuardian then Exit;
  if GuardianState() = 4 then
    RestoreGuardian := False
  else if Exec(ExpandConstant('{sys}\sc.exe'), 'start AppPrivacyLockSvc', '',
    SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0) then
    RestoreGuardian := False;
end;

function InitializeUninstall(): Boolean;
var
  ExePath: String;
  ResultCode: Integer;
begin
  Result := True;
  ExePath := ExpandConstant('{app}\AppPrivacyLock.exe');
  if FileExists(ExePath) then
  begin
    if not Exec(ExePath, '--verify-uninstall', '', SW_SHOWNORMAL, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
    begin
      MsgBox('身份验证未通过或已取消，卸载已中止。' + #13#10 + 'Authentication failed or cancelled. Uninstall aborted.', mbError, MB_OK);
      Result := False;
      Exit;
    end;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ExePath: String;
  VersionMS, VersionLS: Cardinal;
  ResultCode: Integer;
  Attempt: Integer;
  State: Cardinal;
begin
  Result := '';
  ExePath := ExpandConstant('{app}\AppPrivacyLock.exe');

  // If upgrading an existing v1.2.0+ installation, authenticate first and cleanly exit the live tray app
  // VersionMS packs (Major shl 16) or Minor: 1.2.x.x => $00010002
  if FileExists(ExePath) then
  begin
    if not GetVersionNumbers(ExePath, VersionMS, VersionLS) then
    begin
      Result := '无法读取已安装程序的版本，覆盖升级已中止。' + #13#10 +
        'Setup could not verify the installed executable version. Upgrade aborted.';
      Exit;
    end;
    if VersionMS >= $00010002 then
    begin
      if not Exec(ExePath, '--verify-upgrade', '', SW_SHOWNORMAL, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
      begin
        Result := '身份验证未通过或已取消，覆盖升级已中止。' + #13#10 + 'Authentication failed or cancelled. Upgrade aborted.';
        Exit;
      end;
    end;
  end;

  State := GuardianState();
  if (State <> 0) and (State <> 1) then
  begin
    RestoreGuardian := True;
    Exec(ExpandConstant('{sys}\sc.exe'), 'stop AppPrivacyLockSvc', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    for Attempt := 1 to 80 do
    begin
      if GuardianState() = 1 then Exit;
      Sleep(125);
    end;
    Result := '守护服务未能停止，覆盖升级已中止。' + #13#10 + 'Upgrade stopped while waiting for the guardian service.';
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then RestoreExistingGuardian();
end;

procedure DeinitializeSetup();
begin
  RestoreExistingGuardian();
  if RestoreGuardian then
    SuppressibleMsgBox('无法恢复守护服务，请在主程序检查服务状态。', mbError, MB_OK, IDOK);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
  begin
    // Clean up HKCU Run auto-start entry if present
    RegDeleteValue(HKEY_CURRENT_USER, 'Software\Microsoft\Windows\CurrentVersion\Run', 'AppPrivacyLock');
  end;
end;
