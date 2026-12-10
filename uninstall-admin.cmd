@echo off
rem Removes what install-admin.cmd added. Your settings in %APPDATA%\KvmLite are kept.
setlocal
net session >nul 2>&1
if errorlevel 1 (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
schtasks /end /tn "KvmLite" >nul 2>&1
schtasks /delete /tn "KvmLite" /f >nul 2>&1
taskkill /IM KvmLite.exe /F >nul 2>&1
netsh advfirewall firewall delete rule name="KvmLite" program="%ProgramFiles%\KvmLite\KvmLite.exe" >nul 2>&1
timeout /t 1 /nobreak >nul
if exist "%ProgramFiles%\KvmLite" rmdir /s /q "%ProgramFiles%\KvmLite"
echo KvmLite admin install removed. The portable copy still works without admin.
pause
