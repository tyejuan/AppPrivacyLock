; AppPrivacyLock Inno Setup 6 Script
; Build via: iscc /DAppVersion=1.1.1 /DSourceExe="..\publish-scd\AppPrivacyLock.exe" installer\AppPrivacyLock.iss

#ifndef AppVersion
  #define AppVersion "1.2.5"
#endif

#ifndef SourceExe
  #define SourceExe "..\bin\SingleFile\AppPrivacyLock.exe"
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
begin
  Result := '';
  ExePath := ExpandConstant('{app}\AppPrivacyLock.exe');

  // If upgrading an existing v1.2.0+ installation, authenticate first and cleanly exit the live tray app
  // VersionMS packs (Major shl 16) or Minor: 1.2.x.x => $00010002
  if FileExists(ExePath) then
  begin
    if GetVersionNumbers(ExePath, VersionMS, VersionLS) and (VersionMS >= $00010002) then
    begin
      if not Exec(ExePath, '--verify-upgrade', '', SW_SHOWNORMAL, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
      begin
        Result := '身份验证未通过或已取消，覆盖升级已中止。' + #13#10 + 'Authentication failed or cancelled. Upgrade aborted.';
        Exit;
      end;
    end;
  end;

  // Stop existing SYSTEM Guardian Service cleanly before overwriting AppPrivacyLock.exe during upgrades
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop AppPrivacyLockSvc', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(600);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
  begin
    // Clean up HKCU Run auto-start entry if present
    RegDeleteValue(HKEY_CURRENT_USER, 'Software\Microsoft\Windows\CurrentVersion\Run', 'AppPrivacyLock');
  end;
end;
