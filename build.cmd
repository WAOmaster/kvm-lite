@echo off
rem Builds KvmLite.exe with the C# compiler built into Windows 10/11. No admin, no downloads.
cd /d "%~dp0"
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" set CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe
"%CSC%" /nologo /target:winexe /optimize+ /out:KvmLite.exe /win32manifest:app.manifest /r:System.Security.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll KvmLite.cs
if errorlevel 1 (echo BUILD FAILED & exit /b 1)
echo Built KvmLite.exe
