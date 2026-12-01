; Firewalla Dashboard for Windows: the guided installer (Inno Setup 6.3 or later).
;
; windows\build.ps1 puts the program together in windows\build\stage and
; then compiles this file with:
;   ISCC /DAppVersion=1.5 /DAppNumericVersion=1.5.0.0 /DStageDir=<stage> /DOutputDir=<build> installer.iss
;
; What it does, page by page:
;   Welcome, the licence (personal use, as is), What You Need (says so if Windows'
;   OpenSSH Client is missing), where to install, who may open it (this PC
;   only, or the home network too: one Windows Firewall rule), the port,
;   keep this PC awake (off unless ticked; the starting position of the
;   dashboard's own Settings switch, D-1228), then installs, starts the
;   service and waits for the dashboard to answer.
;
; Two folders:
;   {app} (Program Files\Firewalla Dashboard)   the program; replaced by an update
;   {commonappdata}\Firewalla Dashboard         this copy's own config, data,
;                                               logs and runtime: never touched
;                                               by an update; uninstall asks
; The service (FirewallaDashboard, run by WinSW as LOCAL SERVICE) runs
; windows\launcher.py; see windows\FirewallaDashboard.xml.
;
; Running a newer installer over an installed copy is an update: it stops
; the service, replaces the program, keeps {commonappdata}\Firewalla
; Dashboard and offers the earlier answers (from config\windows.env), then
; starts the service again.

#if Ver < EncodeVer(6, 3, 0)
  #error This script needs Inno Setup 6.3 or later.
#endif

#ifndef AppVersion
  #define AppVersion "0.0"
#endif
#ifndef AppNumericVersion
  #define AppNumericVersion "0.0.0.0"
#endif
#ifndef StageDir
  #define StageDir AddBackslash(SourcePath) + "build\stage"
#endif
#ifndef OutputDir
  #define OutputDir AddBackslash(SourcePath) + "build"
#endif

#define AppName "Firewalla Dashboard"
; The service's name, as in windows\FirewallaDashboard.xml (<id>).
#define ServiceId "FirewallaDashboard"
; This copy's own folder, under C:\ProgramData (the launcher's default HOME).
#define HomeFolder "Firewalla Dashboard"
; The one Windows Firewall rule, when the home network may open it.
#define FirewallRule "Firewalla Dashboard"
#define DefaultPort "8180"

[Setup]
; Never change AppId: it is how a newer installer finds the installed copy.
AppId={{6F1B2C4E-8D3A-4F57-9E21-3C7A5B9D0E14}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=Stacy Eiben
AppCopyright=Copyright (c) 2026 Stacy Eiben
VersionInfoCompany=Stacy Eiben
VersionInfoCopyright=Copyright (c) 2026 Stacy Eiben
VersionInfoVersion={#AppNumericVersion}
VersionInfoProductName={#AppName}
VersionInfoDescription={#AppName} installer
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
DisableWelcomePage=no
DirExistsWarning=no
LicenseFile={#StageDir}\LICENSE
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Windows 10 22H2 (build 19045) or Windows 11.
MinVersion=10.0.19045
WizardStyle=modern
; The service is stopped by this installer itself (PrepareToInstall), not by
; Windows' Restart Manager, which would let the service's restart-on-failure
; start it again.
CloseApplications=no
RestartIfNeededByRun=no
SetupLogging=yes
OutputDir={#OutputDir}
OutputBaseFilename=FirewallaDashboard-Setup-{#AppVersion}
Compression=lzma2/max
SolidCompression=yes
UninstallDisplayName={#AppName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Messages]
WelcomeLabel1=Install the Firewalla Dashboard
WelcomeLabel2=A dashboard for your home network behind a Firewalla router. It runs on this PC in the background whenever the PC is on, and you open it in your web browser.%n%nIt only reads your router: it never changes its rules, devices or settings.%n%nIt is free for your own personal use, and you may change it, but it may not be sold or used to make money without the author's permission. It was written by and belongs to Stacy Eiben, and comes as is, with no warranty (the licence is on the next page). It is not made, supported or endorsed by Firewalla Inc.
FinishedHeadingLabel=The Firewalla Dashboard is installed
SelectDirLabel3=The program is installed in the folder below.
SelectDirBrowseLabel=Click Next, or Browse to choose another folder. Only the program goes there: your settings, keys and history are always kept in this PC's ProgramData folder (normally C:\ProgramData\Firewalla Dashboard), so allow a few GB on that drive.

[InstallDelete]
; An update replaces the whole program, so no file of an older version stays
; behind. This copy's own folder (C:\ProgramData\Firewalla Dashboard) isn't here.
Type: filesandordirs; Name: "{app}\app"
Type: filesandordirs; Name: "{app}\claude-worker"
Type: filesandordirs; Name: "{app}\packages"
Type: filesandordirs; Name: "{app}\python"
Type: filesandordirs; Name: "{app}\router"
Type: filesandordirs; Name: "{app}\service"
Type: filesandordirs; Name: "{app}\windows"

[Files]
Source: "{#StageDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Open Firewalla Dashboard"; Filename: "http://localhost:{code:GetPort}/next"
Name: "{group}\Start Firewalla Dashboard"; Filename: "{app}\windows\service-control.cmd"; Parameters: "start"; Comment: "Starts the dashboard (asks for an administrator)"
Name: "{group}\Stop Firewalla Dashboard"; Filename: "{app}\windows\service-control.cmd"; Parameters: "stop"; Comment: "Stops the dashboard until you start it again or Windows restarts (asks for an administrator)"
Name: "{group}\Show the Setup Code"; Filename: "{app}\windows\service-control.cmd"; Parameters: "code"; Comment: "Shows the code the setup page asks for (asks for an administrator)"
Name: "{group}\Open the Log Folder"; Filename: "{commonappdata}\{#HomeFolder}\logs"
Name: "{group}\Uninstall Firewalla Dashboard"; Filename: "{uninstallexe}"

[Run]
Filename: "http://localhost:{code:GetPort}/next"; Description: "Open the dashboard now"; Flags: postinstall shellexec nowait skipifsilent

[Code]
const
  ServiceId = '{#ServiceId}';
  FirewallRule = '{#FirewallRule}';
  DefaultPort = '{#DefaultPort}';
  ServiceKey = 'SYSTEM\CurrentControlSet\Services\{#ServiceId}';

var
  NeedPage: TOutputMsgMemoWizardPage;
  WhoPage: TInputOptionWizardPage;
  PortPage: TInputQueryWizardPage;
  AwakePage: TInputOptionWizardPage;
  PreviousPort, PreviousBind: String;
  WasInstalled: Boolean;
  WebAnswered: Boolean;
  SetupCode: String;
  Problems: String;
  DeleteHome: Boolean;
  CopyId: String;
  WasKeptAwake: Boolean;
  SetSleepNever: Boolean;   { a 1.5 installer set Windows' sleep-when-plugged-in to Never }

{ ---------- helpers ---------- }

function HomeDir: String;
begin
  Result := ExpandConstant('{commonappdata}\{#HomeFolder}');
end;

{ A program in Windows' own System32. In 64-bit mode Exec reaches the real
  System32 (it turns off the 32-bit folder redirection itself). }
function System32(Name: String): String;
begin
  Result := ExpandConstant('{win}\System32\') + Name;
end;

{ Runs a program hidden and waits: its exit code, or -1 if it didn't start. }
function RunHidden(Exe, Params: String): Integer;
var
  Code: Integer;
begin
  Log('Running: ' + Exe + ' ' + Params);
  if Exec(Exe, Params, '', SW_HIDE, ewWaitUntilTerminated, Code) then
    Result := Code
  else begin
    Log('It did not start: ' + SysErrorMessage(Code));
    Result := -1;
  end;
  Log('Exit code: ' + IntToStr(Result));
end;

{ Runs a few lines of PowerShell (no double quotes in them): the exit code.
  As a command, not a script file, so Windows' script policy doesn't apply. }
function PowerShell(Script: String): Integer;
begin
  Result := RunHidden(System32('WindowsPowerShell\v1.0\powershell.exe'),
    '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' + Script + '"');
end;

{ Where Windows keeps this install's uninstall entry (and SetPreviousData's
  values). ExpandConstant turns AppId's leading {{ into {. }
function UninstallKey: String;
begin
  Result := ExpandConstant('Software\Microsoft\Windows\CurrentVersion\Uninstall\{#SetupSetting("AppId")}_is1');
end;

function ServiceInstalled: Boolean;
begin
  Result := RegKeyExists(HKLM, ServiceKey);
end;

function OpenSshPresent: Boolean;
var
  Redirect: Boolean;
begin
  { [Code] sees the 32-bit System32 unless redirection is turned off. }
  Redirect := EnableFsRedirection(False);
  try
    Result := FileExists(System32('OpenSSH\ssh.exe'));
  finally
    EnableFsRedirection(Redirect);
  end;
end;

{ PORT and BIND from an installed copy's config\windows.env. }
procedure ReadWindowsEnv;
var
  Lines: TArrayOfString;
  I, Equals: Integer;
  Name, Value: String;
begin
  PreviousPort := '';
  PreviousBind := '';
  if not LoadStringsFromFile(HomeDir + '\config\windows.env', Lines) then
    Exit;
  for I := 0 to GetArrayLength(Lines) - 1 do begin
    Equals := Pos('=', Lines[I]);
    if (Equals > 1) and (Copy(Trim(Lines[I]), 1, 1) <> '#') then begin
      Name := Trim(Copy(Lines[I], 1, Equals - 1));
      Value := Trim(Copy(Lines[I], Equals + 1, Length(Lines[I])));
      if Name = 'PORT' then PreviousPort := Value;
      if Name = 'BIND' then PreviousBind := Value;
    end;
  end;
end;

// A short text file's first line, trimmed; '' when there is none.
function ReadShortFile(Path: String): String;
var
  Text: AnsiString;
begin
  Result := '';
  if LoadStringFromFile(Path, Text) then begin
    Result := Trim(String(Text));
    if Pos(#10, Result) > 0 then
      Result := Trim(Copy(Result, 1, Pos(#10, Result) - 1));
  end;
end;

{ The Keep This PC Awake box's starting tick: the dashboard's own switch
  (data\keep_awake.json, perhaps changed on Settings since); else, for a copy
  a 1.5 installer set up with the box ticked, ticked; else not ticked. }
function KeepAwakeNow: Boolean;
var
  Text: AnsiString;
begin
  SetSleepNever := GetPreviousData('KeepAwake', '0') = '1';
  if LoadStringFromFile(HomeDir + '\data\keep_awake.json', Text) then
    Result := Pos('"on": true', String(Text)) > 0
  else
    Result := SetSleepNever;
end;

function HomeNetwork: Boolean;
begin
  Result := WhoPage.Values[1];
end;

function ChosenPort: String;
begin
  Result := Trim(PortPage.Values[0]);
end;

// The port for the addresses in [Icons] and [Run] (code:GetPort).
function GetPort(Param: String): String;
begin
  Result := ChosenPort;
end;

procedure AddProblem(Text: String);
begin
  Log('Problem: ' + Text);
  if Problems <> '' then
    Problems := Problems + #13#10;
  Problems := Problems + Text;
end;

{ Stops the service if it is running, waiting up to 60 s: False if it didn't stop. }
function StopService: Boolean;
begin
  Result := PowerShell('$s = Get-Service -Name ' + ServiceId + ' -ErrorAction SilentlyContinue; ' +
    'if (-not $s) { exit 0 }; if ($s.Status -eq ''Stopped'') { exit 0 }; ' +
    'try { $s.Stop() } catch {}; ' +
    'try { $s.WaitForStatus(''Stopped'', [TimeSpan]::FromSeconds(60)); exit 0 } catch { exit 1 }') = 0;
end;

{ ---------- which folders may be touched ---------- }

{ The installer deletes the program's own folders in the install folder
  ([InstallDelete]) and replaces the permissions of everything in it
  (SetProgramRights), and the uninstaller may delete this copy's own folder.
  So both must only ever be folders of this program's own. }

function SameDir(A, B: String): Boolean;
begin
  Result := (A <> '') and (B <> '') and
    (CompareText(RemoveBackslashUnlessRoot(A), RemoveBackslashUnlessRoot(B)) = 0);
end;

// True when Path is Dir itself or anywhere inside it.
function InsideDir(Path, Dir: String): Boolean;
begin
  Result := (Dir <> '') and (Pos(Lowercase(AddBackslash(Dir)), Lowercase(AddBackslash(Path))) = 1);
end;

// A drive's or a network share's top folder (C:\, \\server\share).
function IsRoot(Path: String): Boolean;
begin
  Result := Length(RemoveBackslash(Path)) <= Length(ExtractFileDrive(Path));
end;

function FolderIsEmpty(Dir: String): Boolean;
var
  Found: TFindRec;
begin
  Result := True;
  if FindFirst(AddBackslash(Dir) + '*', Found) then
    try
      repeat
        if (Found.Name <> '.') and (Found.Name <> '..') then begin
          Result := False;
          Exit;
        end;
      until not FindNext(Found);
    finally
      FindClose(Found);
    end;
end;

{ A folder this program was installed in: its service wrapper and its
  launcher, both. The wrapper's name is this program's own (no other program
  has service\FirewallaDashboard.exe), and the launcher alone isn't enough: a
  copy of the project's source has windows\launcher.py too, with its own
  app\ folder, which an install would delete. }
function HoldsThisProgram(Dir: String): Boolean;
begin
  Result := FileExists(AddBackslash(Dir) + 'service\{#ServiceId}.exe') and
    FileExists(AddBackslash(Dir) + 'windows\launcher.py');
end;

// The folder of all user profiles (C:\Users), '' if unknown.
function ProfilesDir: String;
var
  Value: String;
begin
  Result := '';
  if RegQueryStringValue(HKLM, 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList', 'ProfilesDirectory', Value) then begin
    StringChangeEx(Value, '%SystemDrive%', GetEnv('SystemDrive'), True);
    Result := Value;
  end;
end;

// A main folder of this PC that must never be the install folder itself.
function IsMainFolder(Dir: String): Boolean;
begin
  Result := IsRoot(Dir) or
    SameDir(Dir, ExpandConstant('{commonpf64}')) or SameDir(Dir, ExpandConstant('{commonpf32}')) or
    SameDir(Dir, ExpandConstant('{commonappdata}')) or
    SameDir(Dir, ProfilesDir) or SameDir(ExtractFileDir(RemoveBackslash(Dir)), ProfilesDir) or
    SameDir(Dir, ExtractFileDir(GetEnv('USERPROFILE'))) or SameDir(Dir, GetEnv('USERPROFILE'));
end;

{ Why Dir can't be the install folder, or '' when it can: a folder that
  doesn't exist yet, an empty one, or one this program is installed in.
  Offer is set when installing into a new folder inside it would do. }
function FolderProblem(Dir: String; var Offer: Boolean): String;
begin
  Result := '';
  Offer := False;
  Dir := RemoveBackslashUnlessRoot(Dir);
  if InsideDir(Dir, ExpandConstant('{win}')) then
    Result := Dir + ' is part of Windows itself. Choose another folder, for example ' +
      ExpandConstant('{commonpf64}\{#AppName}') + '.'
  else if InsideDir(Dir, HomeDir) then
    Result := Dir + ' is where the dashboard keeps its settings, keys and history. Choose another folder, for example ' +
      ExpandConstant('{commonpf64}\{#AppName}') + '.'
  else if IsMainFolder(Dir) then begin
    Result := Dir + ' is one of this PC''s main folders (a drive, Program Files, ProgramData or a user''s own folder). ' +
      'The installer replaces what is in the folder you choose, so it needs a folder of its own.';
    Offer := True;
  end else if DirExists(Dir) and not FolderIsEmpty(Dir) and not HoldsThisProgram(Dir) then begin
    Result := Dir + ' already has other things in it. The installer replaces what is in the folder you choose ' +
      'and sets who may change it, so it needs a new or empty folder (or the one the dashboard is installed in).';
    Offer := True;
  end;
end;

{ This copy's own folder, only when it is exactly C:\ProgramData\Firewalla
  Dashboard (whatever ProgramData is called on this PC): never empty, never
  a drive's top folder, never ProgramData itself. }
function HomeIsSafe: Boolean;
var
  Base, Home: String;
begin
  Base := RemoveBackslash(ExpandConstant('{commonappdata}'));
  Home := HomeDir;
  Result := (Base <> '') and not IsRoot(Base) and not IsRoot(Home) and
    SameDir(ExtractFileDir(Home), Base) and (CompareText(ExtractFileName(Home), '{#HomeFolder}') = 0);
  if not Result then
    Log('Refusing to touch this copy''s folder: "' + Home + '" isn''t ProgramData\{#HomeFolder}.');
end;

{ ---------- the pages ---------- }

procedure InitializeWizard;
var
  Need: String;
begin
  WasInstalled := ServiceInstalled;
  ReadWindowsEnv;
  { An update skips the folder page (it updates the copy where it is): say so. }
  if WasInstalled then begin
    WizardForm.WelcomeLabel1.Caption := 'Update the Firewalla Dashboard';
    WizardForm.WelcomeLabel2.Caption := 'The dashboard is already installed on this PC, in ' + WizardDirValue + '.' + #13#10#13#10 +
      'This updates that copy where it is. Your settings, keys and history are kept, and you can change who may ' +
      'open it and the port on the next pages.' + #13#10#13#10 +
      'To move it to another folder instead, cancel, uninstall it (keep your settings when asked) and install it again.' + #13#10#13#10 +
      'It is free for your own personal use and belongs to its author, Stacy Eiben; it comes as is, with no warranty ' +
      '(the licence is on the next page).';
  end;

  Need :=
    'A Firewalla router (Gold or Purple series) in Router mode, and the Firewalla app on your phone, ' +
    'signed in as the box''s owner.' + #13#10#13#10 +
    'SSH turned on in the Firewalla app (Settings > Advanced > Configurations > SSH Console). The dashboard''s ' +
    'setup page asks for its password once, makes its own read-only key for your router and then forgets the password.' + #13#10#13#10 +
    'This PC stays on and awake: the dashboard watches your network only while the PC runs. (The next pages offer ' +
    'to keep it awake while it is plugged in.)' + #13#10#13#10 +
    'A fixed address for this PC: in the Firewalla app, tap Devices, find this PC, tap its IP address and choose ' +
    'Reserved. The dashboard''s key on your router works only from this PC''s address.' + #13#10#13#10 +
    'Optional, later, in the dashboard''s own setup page: a Firewalla MSP token, an email app password, an Anthropic ' +
    'API key for Ask Claude. This installer asks for no keys or passwords.';
  { Said first when it is missing, so it isn't missed. }
  if not OpenSshPresent then
    Need :=
      'MISSING ON THIS PC: Windows'' OpenSSH Client, which the dashboard uses to reach your router. You can go on ' +
      'installing; add it before the dashboard''s setup: Settings > System > Optional features > View features ' +
      '(Add a feature), search for OpenSSH Client, tick it and click Next, then Add (Windows 10: Settings > Apps > ' +
      'Optional features > Add a feature). Then restart the dashboard (Start menu > Firewalla Dashboard > Stop ' +
      'Firewalla Dashboard, then Start Firewalla Dashboard).' + #13#10#13#10 + Need;
  { A box that scrolls, so the list fits whatever the screen's text size. }
  NeedPage := CreateOutputMsgMemoPage(wpLicense, 'What You Need', 'Check these before you go on.',
    'The dashboard needs these to work:', Need);

  WhoPage := CreateInputOptionPage(wpSelectDir, 'Who May Open It',
    'Which devices may open the dashboard?',
    'The dashboard is a web page that this PC serves. It has no login, so choose who may open it.' + #13#10#13#10 +
    'Your home network too: the installer adds one rule to Windows Firewall that lets devices on your own network ' +
    '(never the internet) reach the dashboard''s port, and only while Windows treats this network as Private. ' +
    'Uninstalling removes the rule.',
    True, False);
  WhoPage.Add('Only this PC');
  WhoPage.Add('This PC and other devices on my home network (phones, tablets, other computers)');
  WhoPage.Values[1] := PreviousBind = '0.0.0.0';
  WhoPage.Values[0] := not WhoPage.Values[1];

  PortPage := CreateInputQueryPage(WhoPage.ID, 'Port',
    'Which port should the dashboard use?',
    'The dashboard''s address ends in this number: http://localhost:8180/next for port 8180.' + #13#10#13#10 +
    '8180 is offered. If the installer says it is in use, pick another number from 1024 to 65535 that ' +
    'nothing else on this PC uses, for example 8181 or 8280, and remember it: it is part of the address.');
  PortPage.Add('Port:', False);
  if PreviousPort <> '' then
    PortPage.Values[0] := PreviousPort
  else
    PortPage.Values[0] := DefaultPort;

  AwakePage := CreateInputOptionPage(PortPage.ID, 'Keep This PC Awake',
    'The dashboard works only while this PC is awake.',
    'If this PC goes to sleep, the dashboard stops watching your network until it wakes. Tick the box and the ' +
    'dashboard asks Windows not to let this PC sleep while it is plugged in. The screen still turns off, and on ' +
    'battery the PC still sleeps as before. Windows'' own sleep settings aren''t changed.' + #13#10#13#10 +
    'You can change this any time on the dashboard''s Settings page (Keep This PC Awake).',
    False, False);
  AwakePage.Add('Keep this PC awake while it is plugged in');
  AwakePage.Values[0] := KeepAwakeNow;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  Port: Integer;
  Code: Integer;
  Problem, Instead: String;
  Offer: Boolean;
begin
  Result := True;

  if CurPageID = wpSelectDir then begin
    Problem := FolderProblem(WizardDirValue, Offer);
    if Problem <> '' then begin
      Result := False;
      if Offer then begin
        Instead := AddBackslash(RemoveBackslashUnlessRoot(WizardDirValue)) + '{#AppName}';
        if SuppressibleMsgBox(Problem + #13#10#13#10 + 'Install into a new folder inside it instead?' + #13#10 +
             Instead, mbConfirmation, MB_YESNO, IDNO) = IDYES then begin
          WizardForm.DirEdit.Text := Instead;
          { Goes on at once if the new folder will do; otherwise the page
            stays, with the new folder filled in, and says why on Next. }
          Result := FolderProblem(Instead, Offer) = '';
        end;
      end else
        SuppressibleMsgBox(Problem, mbError, MB_OK, IDOK);
      Exit;
    end;
  end;

  if (CurPageID = WhoPage.ID) and HomeNetwork then begin
    { Other devices can reach it only through a Private network. }
    if PowerShell('if (Get-NetConnectionProfile -ErrorAction SilentlyContinue | Where-Object { $_.NetworkCategory -eq ''Private'' }) ' +
                  '{ exit 0 } else { exit 1 }') = 1 then
      SuppressibleMsgBox('Windows treats the network this PC is on as Public, so other devices won''t be able to ' +
        'open the dashboard yet.' + #13#10#13#10 +
        'If this is your home network, change it to Private: Settings > Network & internet > Wi-Fi or Ethernet > ' +
        'your network > Network profile type > Private. You can do that before or after installing.',
        mbInformation, MB_OK, IDOK);
  end;

  if CurPageID = PortPage.ID then begin
    Port := StrToIntDef(ChosenPort, -1);
    if (Port < 1024) or (Port > 65535) or (IntToStr(Port) <> ChosenPort) then begin
      SuppressibleMsgBox('The port must be a whole number from 1024 to 65535, for example 8180.', mbError, MB_OK, IDOK);
      Result := False;
      Exit;
    end;
    { The installed dashboard uses its own port now: that one isn't "in use". }
    if not (WasInstalled and (ChosenPort = PreviousPort)) then begin
      Code := PowerShell('$p = ' + ChosenPort + '; ' +
        'if (Get-NetTCPConnection -State Listen -LocalPort $p -ErrorAction SilentlyContinue) { exit 2 }; ' +
        'try { $l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $p); $l.Start(); $l.Stop() } ' +
        'catch { exit 3 }; exit 0');
      if Code = 2 then begin
        SuppressibleMsgBox('Port ' + ChosenPort + ' is in use by another program on this PC right now. ' +
          'Pick another number, for example ' + IntToStr(Port + 1) + '.', mbError, MB_OK, IDOK);
        Result := False;
      end else if Code = 3 then begin
        SuppressibleMsgBox('Windows keeps port ' + ChosenPort + ' for itself on this PC, so the dashboard can''t use it. ' +
          'Pick another number, for example 8280.', mbError, MB_OK, IDOK);
        Result := False;
      end;
    end;
  end;
end;

function UpdateReadyMemo(Space, NewLine, MemoUserInfoInfo, MemoDirInfo, MemoTypeInfo,
  MemoComponentsInfo, MemoGroupInfo, MemoTasksInfo: String): String;
begin
  Result := MemoDirInfo + NewLine + NewLine +
    'Who may open it:' + NewLine + Space;
  if HomeNetwork then
    Result := Result + 'this PC and other devices on your home network (one Windows Firewall rule for port ' + ChosenPort + ')'
  else
    Result := Result + 'only this PC';
  Result := Result + NewLine + NewLine + 'Address:' + NewLine + Space + 'http://localhost:' + ChosenPort + '/next';
  Result := Result + NewLine + NewLine + 'Keep this PC awake while plugged in:' + NewLine + Space;
  if AwakePage.Values[0] then
    Result := Result + 'yes (change it any time on the dashboard''s Settings page)'
  else
    Result := Result + 'no (change it any time on the dashboard''s Settings page)';
  Result := Result + NewLine + NewLine + 'This copy''s settings, keys and history:' + NewLine + Space + HomeDir;
  if WasInstalled then
    Result := Result + ' (kept as they are)';
end;

procedure RegisterPreviousData(PreviousDataKey: Integer);
begin
  { Read back by the uninstaller, for its closing note. 'KeepAwake' = 1 means
    an installer before D-1228 (1.5) set Windows' own sleep-when-plugged-in to
    Never; installers since don't touch it, so an update only carries it on. }
  if SetSleepNever then
    SetPreviousData(PreviousDataKey, 'KeepAwake', '1')
  else
    SetPreviousData(PreviousDataKey, 'KeepAwake', '0');
end;

{ ---------- installing ---------- }

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Offer: Boolean;
begin
  { Checked again here, before anything is deleted: an update or a silent
    install (/DIR=) never shows the folder page. }
  Result := FolderProblem(ExpandConstant('{app}'), Offer);
  if Result <> '' then begin
    Result := 'Nothing was installed. ' + Result + ' Run the installer again and choose a new folder, for example ' +
      ExpandConstant('{commonpf64}\{#AppName}') + '.';
    Exit;
  end;
  if ServiceInstalled then begin
    WizardForm.PreparingLabel.Caption := 'Stopping the dashboard...';
    if not StopService then
      Result := 'The Firewalla Dashboard service didn''t stop within a minute, so nothing was changed. ' +
        'Restart this PC and run the installer again.';
  end;
  { The finish page shows the new start's setup code, never an old one. }
  if HomeIsSafe then
    DeleteFile(HomeDir + '\config\setup_code.txt');
end;

procedure SetStatus(Text: String);
begin
  WizardForm.StatusLabel.Caption := Text;
  Log(Text);
end;

{ The program folder: Administrators and SYSTEM may change it; everyone,
  the service's LOCAL SERVICE among them, may only read and run it. Set
  here, not inherited, so it is the same wherever it is installed (outside
  Program Files, ordinary users could otherwise change what the service runs). }
procedure SetProgramRights;
var
  App: String;
  Offer: Boolean;
begin
  App := ExpandConstant('{app}');
  { PrepareToInstall checked it; checked again, as /reset /T reaches everything in it. }
  if FolderProblem(App, Offer) <> '' then begin
    AddProblem('The program folder''s permissions weren''t set: ' + App + ' isn''t a folder of its own.');
    Exit;
  end;
  if RunHidden(System32('icacls.exe'), '"' + App + '" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F ' +
         '*S-1-5-32-545:(OI)(CI)RX *S-1-5-19:(OI)(CI)RX') <> 0 then
    AddProblem('The program folder''s permissions couldn''t be set.')
  else
    RunHidden(System32('icacls.exe'), '"' + App + '\*" /reset /T /C /Q');
end;

{ This copy's own folder: LOCAL SERVICE (the service), SYSTEM and
  Administrators only, nobody else, not even to read: it holds the router
  key, the other keys, the setup code and the network's history. The same
  three the launcher sets at each start (windows\launcher.py, make_private),
  with full control for LOCAL SERVICE so the launcher can set them again.
  An administrator opens it with "Continue" in File Explorer or from an
  app run as administrator. }
procedure MakeHome;
var
  Home: String;
begin
  Home := HomeDir;
  if not HomeIsSafe then begin
    AddProblem('This copy''s folder ' + Home + ' isn''t where it should be, so it was left alone.');
    Exit;
  end;
  ForceDirectories(Home + '\config');
  ForceDirectories(Home + '\data');
  ForceDirectories(Home + '\logs');
  if RunHidden(System32('icacls.exe'), '"' + Home + '" /inheritance:r /grant:r *S-1-5-19:(OI)(CI)F *S-1-5-18:(OI)(CI)F ' +
         '*S-1-5-32-544:(OI)(CI)F') <> 0 then
    AddProblem('The permissions of ' + Home + ' couldn''t be set.')
  else
    RunHidden(System32('icacls.exe'), '"' + Home + '\*" /reset /T /C /Q');
end;

{ config\windows.env: only this file in config\ is written; everything else
  there (keys, settings.env) stays as it is. }
procedure WriteWindowsEnv;
var
  Bind, Text: String;
begin
  if not HomeIsSafe then
    Exit;
  if HomeNetwork then Bind := '0.0.0.0' else Bind := '127.0.0.1';
  Text := '# Written by the Firewalla Dashboard installer; run it again to change these.' + #10 +
    '# PORT: the port the dashboard opens on. BIND: 127.0.0.1 this PC only, 0.0.0.0 the home network too' + #10 +
    '# (the installer then adds the Windows Firewall rule "' + FirewallRule + '").' + #10 +
    'PORT=' + ChosenPort + #10 +
    'BIND=' + Bind + #10;
  if not SaveStringToFile(HomeDir + '\config\windows.env', Text, False) then
    AddProblem('config\windows.env couldn''t be written.');
end;

procedure SetFirewall;
var
  Netsh: String;
begin
  Netsh := System32('netsh.exe');
  { Removed first in both cases: an update may change the port or the choice. }
  RunHidden(Netsh, 'advfirewall firewall delete rule name="' + FirewallRule + '"');
  if HomeNetwork then
    if RunHidden(Netsh, 'advfirewall firewall add rule name="' + FirewallRule + '" dir=in action=allow protocol=TCP ' +
           'localport=' + ChosenPort + ' profile=private remoteip=localsubnet ' +
           'description="Lets devices on your home network open the Firewalla Dashboard (added by its installer)"') <> 0 then
      AddProblem('The Windows Firewall rule couldn''t be added, so other devices can''t open the dashboard yet.');
end;

{ data\keep_awake.json: the starting position of the dashboard's Keep This
  PC Awake switch (D-1228; app\setup.py keeps the PC awake from it). Written
  each time, so the box ticked here is what the dashboard does; Settings
  changes it after. Windows' own power settings are not touched. }
procedure WriteKeepAwake;
var
  On: String;
begin
  if not HomeIsSafe then
    Exit;
  if AwakePage.Values[0] then On := 'true' else On := 'false';
  if not SaveStringToFile(HomeDir + '\data\keep_awake.json', '{"on": ' + On + ', "by": "installer"}', False) then
    AddProblem('The Keep This PC Awake choice couldn''t be saved: set it on the dashboard''s Settings page.');
end;

procedure StartService;
var
  Wrapper: String;
  Code: Integer;
begin
  Wrapper := ExpandConstant('{app}\service\{#ServiceId}.exe');
  if not ServiceInstalled then begin
    SetStatus('Adding the dashboard''s service...');
    if RunHidden(Wrapper, 'install') <> 0 then begin
      AddProblem('The dashboard''s service couldn''t be added to Windows.');
      Exit;
    end;
  end;
  SetStatus('Starting the dashboard...');
  Code := RunHidden(System32('sc.exe'), 'start ' + ServiceId);
  { 1056: it is running already. }
  if (Code <> 0) and (Code <> 1056) then begin
    AddProblem('The dashboard''s service didn''t start (code ' + IntToStr(Code) + ').');
    Exit;
  end;
  SetStatus('Waiting for the dashboard to answer (up to a minute)...');
  WebAnswered := PowerShell('$u = ''http://127.0.0.1:' + ChosenPort + '/next''; $end = (Get-Date).AddSeconds(60); ' +
    'while ((Get-Date) -lt $end) { try { $q = [System.Net.HttpWebRequest]::Create($u); $q.Proxy = $null; ' +
    '$q.Timeout = 5000; $r = $q.GetResponse(); $c = [int]$r.StatusCode; $r.Close(); if ($c -eq 200) { exit 0 } } ' +
    'catch {}; Start-Sleep -Seconds 1 }; exit 1') = 0;
  if WebAnswered then
    SetupCode := ReadShortFile(HomeDir + '\config\setup_code.txt')
  else
    AddProblem('The dashboard didn''t answer at http://127.0.0.1:' + ChosenPort + '/next within a minute.');
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then begin
    SetStatus('Setting the folders'' permissions...');
    SetProgramRights;
    MakeHome;
    WriteWindowsEnv;
    SetStatus('Setting Windows Firewall...');
    SetFirewall;
    WriteKeepAwake;
    StartService;
    if Problems <> '' then
      SuppressibleMsgBox('Something didn''t work:' + #13#10#13#10 + Problems + #13#10#13#10 +
        'The log is in ' + HomeDir + '\logs (dashboard.log, and FirewallaDashboard.wrapper.log for the service). ' +
        'Start menu > Firewalla Dashboard > Open the Log Folder opens it (click Continue if Windows asks).',
        mbError, MB_OK, IDOK);
  end;
end;

procedure CurPageChanged(CurPageID: Integer);
var
  Text: String;
  Grown: Integer;
begin
  if CurPageID <> wpFinished then
    Exit;
  if WebAnswered then begin
    Text := 'The dashboard is running. It starts by itself whenever this PC starts, even before anyone signs in.' + #13#10#13#10 +
      'Open it at http://localhost:' + ChosenPort + '/next (Start menu > Firewalla Dashboard).';
    if HomeNetwork then
      Text := Text + ' From another device on your home network: http://' + GetComputerNameString + ':' + ChosenPort + '/next';
    Text := Text + #13#10#13#10 + 'The first time, it opens its setup page. That asks for this setup code:' + #13#10#13#10;
    if SetupCode <> '' then
      Text := Text + '        ' + SetupCode
    else
      Text := Text + '        (not found: Start menu > Firewalla Dashboard > Show the Setup Code)';
    Text := Text + #13#10#13#10 + 'A new code is made each time the dashboard starts: Start menu > Firewalla Dashboard > Show the Setup Code.';
  end else
    Text := 'The program is installed, but the dashboard didn''t answer:' + #13#10#13#10 + Problems + #13#10#13#10 +
      'Look in its log: ' + HomeDir + '\logs\dashboard.log (Start menu > Firewalla Dashboard > Open the Log Folder; ' +
      'click Continue if Windows asks). Start menu > Start Firewalla Dashboard tries again.';
  WizardForm.FinishedLabel.Caption := Text;
  Grown := WizardForm.AdjustLabelHeight(WizardForm.FinishedLabel);
  WizardForm.RunList.Top := WizardForm.RunList.Top + Grown;
end;

{ ---------- uninstalling ---------- }

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Wrapper, Note, KeepAwake: String;
begin
  if CurUninstallStep = usUninstall then begin
    { Read now: the uninstall entry is gone by the end. }
    WasKeptAwake := RegQueryStringValue(HKLM, UninstallKey, 'Inno Setup CodeFile: KeepAwake', KeepAwake) and (KeepAwake = '1');
    CopyId := ReadShortFile(HomeDir + '\config\copy_id');
    StopService;
    Wrapper := ExpandConstant('{app}\service\{#ServiceId}.exe');
    if ServiceInstalled then
      if RunHidden(Wrapper, 'uninstall') <> 0 then
        RunHidden(System32('sc.exe'), 'delete ' + ServiceId);
    RunHidden(System32('netsh.exe'), 'advfirewall firewall delete rule name="' + FirewallRule + '"');
    DeleteHome := False;
    { Asked only when the folder is exactly ProgramData\Firewalla Dashboard. }
    if HomeIsSafe and DirExists(HomeDir) and not UninstallSilent then
      DeleteHome := MsgBox('Also delete this copy''s settings, keys and history?' + #13#10#13#10 +
        'They are in ' + HomeDir + '. Keep them (No) to install the dashboard again later with everything as it was. ' +
        'Delete them (Yes) to remove the dashboard completely; that can''t be undone.',
        mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES;
  end;

  if CurUninstallStep = usPostUninstall then begin
    { Checked once more right before it is deleted. }
    if DeleteHome and HomeIsSafe then
      DelTree(HomeDir, True, True, True)
    else
      DeleteHome := False;
    Note := 'The Firewalla Dashboard is removed from this PC.' + #13#10#13#10 +
      'Your router still has this copy''s key line';
    if CopyId <> '' then
      Note := Note + ' (it ends in firewalla-dashboard-shared-' + CopyId + ': note this name now, the removal steps ask for it)';
    Note := Note + '. It can only read the router through the read-only filter, and only from this PC''s address, ' +
      'but you may remove it: the README''s section Removing It lists everything to do, and its step 3 (Remove Its Key From the Router) says how ' +
      '(github.com/eibensl/firewalla-dashboard).' + #13#10#13#10 +
      'The read-only filter on the router stays too. Leave it there if another copy of the dashboard, for example ' +
      'on a NAS, still watches this router; the same README section says how to remove it when none does.';
    if not DeleteHome then
      Note := Note + #13#10#13#10 + 'This copy''s settings, keys and history are kept in ' + HomeDir +
        '. A new install uses them again; delete that folder to remove them.';
    if WasKeptAwake then
      Note := Note + #13#10#13#10 + 'This PC''s sleep setting stays at Never while plugged in. To change it: ' +
        'Settings > System > Power & battery > Screen, sleep & hibernate timeouts.';
    if not UninstallSilent then
      MsgBox(Note, mbInformation, MB_OK);
  end;
end;
