@echo off
setlocal enabledelayedexpansion

echo ============================================================================
echo   FORENLOG - Portable Windows Forensic Executable Builder (PyInstaller)
echo ============================================================================
echo.

REM Change to script directory
cd /d "%~dp0"

REM Check Python availability (handle WindowsApps alias)
set "PYTHON_EXE=python"
%PYTHON_EXE% --version >nul 2>&1
if %ERRORLEVEL% NEQ 0 (
    if exist "%LOCALAPPDATA%\Python\bin\python.exe" (
        set "PYTHON_EXE=%LOCALAPPDATA%\Python\bin\python.exe"
    ) else (
        py -3 --version >nul 2>&1
        if !ERRORLEVEL! EQU 0 (
            set "PYTHON_EXE=py -3"
        ) else (
            echo [ERROR] Python is not accessible. Install Python 3.12+ and add it to PATH.
            exit /b 1
        )
    )
)

echo [1/4] Verifying PyInstaller installation...
"%PYTHON_EXE%" -m PyInstaller --version >nul 2>&1
if %ERRORLEVEL% NEQ 0 (
    echo [INFO] Installing dependencies from requirements.txt...
    "%PYTHON_EXE%" -m pip install --upgrade pip
    "%PYTHON_EXE%" -m pip install -r requirements.txt
    if %ERRORLEVEL% NEQ 0 (
        echo [ERROR] Failed to install requirements.
        exit /b 1
    )
)

echo [2/4] Cleaning previous build artifacts...
if exist build rmdir /s /q build
if exist dist rmdir /s /q dist
if exist ForenLog.spec del /q ForenLog.spec

echo [3/4] Building portable ForenLog.exe...
"%PYTHON_EXE%" -m PyInstaller ^
    --noconfirm ^
    --clean ^
    --onefile ^
    --windowed ^
    --name ForenLog ^
    --paths "%~dp0" ^
    --hidden-import config ^
    --hidden-import permissions ^
    --hidden-import system_info ^
    --hidden-import usb_detector ^
    --hidden-import hash_verifier ^
    --hidden-import log_collector ^
    --hidden-import report_generator ^
    --hidden-import gui ^
    main.py

if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] PyInstaller build failed.
    exit /b 1
)

echo [4/4] Build completed successfully!
echo.
echo Output Executable : %~dp0dist\ForenLog.exe
echo.
echo ============================================================================
echo   DEPLOYMENT AND ADMINISTRATOR EXECUTION INSTRUCTIONS
echo ============================================================================
echo   1. Copy dist\ForenLog.exe to the root of your forensic USB pen drive.
echo   2. Plug the USB drive into the powered-on target Windows 10/11 laptop.
echo   3. Standard logs (System, Application, Setup, PowerShell) can be acquired
echo      by double-clicking ForenLog.exe.
echo   4. To acquire Security.evtx (which requires Administrator privileges):
echo      Right-click ForenLog.exe on the USB drive and choose
echo      "Run as administrator", then approve the Windows UAC prompt.
echo ============================================================================
pause
