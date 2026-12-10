@echo off
rem OPTIONAL. Only for PCs where you have admin rights. KvmLite works without this.
rem Adds: control of admin windows (runs KvmLite with admin rights at sign-in),
rem       a firewall rule (private/work networks) so discovery and incoming connections always work,
rem       a proper install in Program Files.
setlocal
net session >nul 2>&1
if errorlevel 1 (
  echo Asking Windows for admin rights...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%USERDOMAIN%\%USERNAME%' -Verb RunAs"
  exit /b
)
set "TASKUSER=%~1"
if "%TASKUSER%"=="" set "TASKUSER=%USERDOMAIN%\%USERNAME%"
cd /d "%~dp0"
if not exist KvmLite.exe call build.cmd
if not exist KvmLite.exe goto :fail

set "DEST=%ProgramFiles%\KvmLite"
schtasks /end /tn "KvmLite" >nul 2>&1
taskkill /IM KvmLite.exe /F >nul 2>&1
timeout /t 1 /nobreak >nul
if not exist "%DEST%" mkdir "%DEST%"
copy /y KvmLite.exe "%DEST%\KvmLite.exe" >nul || goto :fail

rem keep the settings made with the portable copy
if exist KvmLite.ini if not exist "%APPDATA%\KvmLite\KvmLite.ini" (
  if not exist "%APPDATA%\KvmLite" mkdir "%APPDATA%\KvmLite"
  copy /y KvmLite.ini "%APPDATA%\KvmLite\KvmLite.ini" >nul
)

netsh advfirewall firewall delete rule name="KvmLite" program="%DEST%\KvmLite.exe" >nul 2>&1
netsh advfirewall firewall add rule name="KvmLite" dir=in action=allow program="%DEST%\KvmLite.exe" enable=yes profile=private,domain >nul || goto :fail

schtasks /create /tn "KvmLite" /tr "\"%DEST%\KvmLite.exe\" --tray" /sc onlogon /ru "%TASKUSER%" /it /rl highest /f >nul || goto :fail
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v KvmLite /f >nul 2>&1
schtasks /run /tn "KvmLite" >nul

echo.
echo KvmLite is installed for %TASKUSER% and running with admin rights (look in the tray).
echo It will start by itself every time you sign in. To remove it, run uninstall-admin.cmd.
pause
exit /b 0

:fail
echo.
echo Install did not finish. Nothing important was changed; you can run it again.
pause
exit /b 1
