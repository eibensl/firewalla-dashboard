@echo off
rem The Start menu's Start, Stop and Show the Setup Code for the Firewalla
rem Dashboard (its shortcuts are made by the installer):
rem   service-control.cmd start | stop | code
rem Each needs an administrator: only one may start or stop a service, and
rem the setup code is in this copy's private config folder. So it first asks
rem Windows for that (the usual "Do you want to allow this app to make
rem changes to your device?") and runs again with it.
setlocal
set "SERVICE=FirewallaDashboard"
set "CODE_FILE=%ProgramData%\Firewalla Dashboard\config\setup_code.txt"
set "ACTION=%~1"
if /i not "%ACTION%"=="start" if /i not "%ACTION%"=="stop" if /i not "%ACTION%"=="code" (
    echo Use: %~nx0 start, stop or code
    exit /b 2
)

rem fltmc answers only to an administrator.
fltmc >nul 2>&1
if errorlevel 1 (
    if /i "%~2"=="again" (
        echo This needs an administrator, and Windows didn't give it.
        pause
        exit /b 1
    )
    powershell -NoProfile -NonInteractive -Command "try { Start-Process -FilePath '%~f0' -ArgumentList '%ACTION% again' -Verb RunAs -ErrorAction Stop } catch { exit 1 }"
    exit /b
)

if /i "%ACTION%"=="start" (
    net start %SERVICE%
    echo It may take up to a minute before the dashboard's page opens.
)
if /i "%ACTION%"=="stop" (
    net stop %SERVICE%
    echo The dashboard stays stopped until you start it again or Windows restarts.
)
if /i "%ACTION%"=="code" (
    if exist "%CODE_FILE%" (
        echo The setup code for this start of the dashboard:
        echo.
        type "%CODE_FILE%"
        echo.
        echo A new code is made each time the dashboard starts.
    ) else (
        echo There is no setup code yet: start the dashboard first.
    )
)
pause
