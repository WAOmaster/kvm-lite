@echo off
rem Builds KvmLite-<version>.msi. Needs the free WiX Toolset 3.14 (https://github.com/wixtoolset/wix3/releases):
rem unzip wix314-binaries.zip anywhere and set WIX to that folder, or put it in ..\..\..\tools\wix314.
setlocal
cd /d "%~dp0"
set VERSION=2.1.0
if "%WIX%"=="" set "WIX=%~dp0..\..\..\tools\wix314"
if not exist "%WIX%\candle.exe" if exist "%WIX%\bin\candle.exe" set "WIX=%WIX%\bin"
if not exist "%WIX%\candle.exe" (echo WiX 3.14 not found. Set WIX to its folder. & exit /b 1)
call "%~dp0build.cmd" || exit /b 1
cd installer
"%WIX%\candle.exe" -nologo -arch x64 -dVersion=%VERSION% KvmLite.wxs -out obj\KvmLite.wixobj || goto :fail
"%WIX%\light.exe" -nologo -ext WixUIExtension -cultures:en-us obj\KvmLite.wixobj -out "..\KvmLite-%VERSION%.msi" || goto :fail
echo Built KvmLite-%VERSION%.msi
exit /b 0
:fail
echo MSI BUILD FAILED
exit /b 1
