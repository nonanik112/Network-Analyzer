:: bin/netanalyzer.bat (Windows için)
@echo off
setlocal

:: Ruby path bul
where ruby >nul 2>nul
if %errorlevel% neq 0 (
    echo Ruby not found in PATH
    exit /b 1
)

:: Script dizini
set "SCRIPT_DIR=%~dp0"
set "LIB_PATH=%SCRIPT_DIR%..\lib"

:: Çalıştır
ruby -I "%LIB_PATH%" "%SCRIPT_DIR%netanalyzer" %*

endlocal