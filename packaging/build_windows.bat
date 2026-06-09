@echo off
REM Build CyberOfficer.exe (onedir) and a double-click installer for Windows.
REM Run from the PROJECT ROOT:  packaging\build_windows.bat
setlocal

echo ^> 1/3  Ensuring build tools...
python -m pip install --quiet --upgrade pyinstaller

echo ^> 2/3  Building the app (onedir, no console window)...
if exist build rmdir /s /q build
if exist dist  rmdir /s /q dist
pyinstaller packaging\cyberofficer.spec --noconfirm
if errorlevel 1 ( echo BUILD FAILED & exit /b 1 )

echo ^> 3/3  Compiling the installer with Inno Setup...
REM Requires Inno Setup (free): https://jrsoftware.org/isdl.php  (provides ISCC.exe)
where ISCC >nul 2>nul
if errorlevel 1 (
  echo   Inno Setup not found. Install it, then run:  ISCC packaging\installer.iss
  echo   ^(The built app is ready in dist\CyberOfficer\ regardless.^)
  exit /b 0
)
ISCC packaging\installer.iss

echo Done. Installer is in  dist\CyberOfficerSetup.exe
endlocal
