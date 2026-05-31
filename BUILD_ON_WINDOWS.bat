@echo off
title NordVPN Guard - Builder
echo ============================================
echo   NordVPN Guard - Windows EXE Builder
echo ============================================
echo.

:: Check Python
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python not found. Please install Python 3.9+ from python.org
    echo         Make sure to check "Add Python to PATH" during install.
    pause
    exit /b 1
)

echo [1/4] Installing dependencies...
pip install pyinstaller pystray pillow psutil --quiet
if errorlevel 1 (
    echo [ERROR] Failed to install dependencies.
    pause
    exit /b 1
)

echo [2/4] Building NordVPN_Guard.exe ...
pyinstaller --onefile --windowed --name NordVPN_Guard ^
    --hidden-import pystray._win32 ^
    --hidden-import PIL._tkinter_finder ^
    --hidden-import psutil ^
    --hidden-import winreg ^
    --hidden-import ctypes ^
    --hidden-import ctypes.wintypes ^
    main.py

if errorlevel 1 (
    echo [ERROR] Build failed. See output above.
    pause
    exit /b 1
)

echo.
echo [3/4] Cleaning up build files...
rmdir /s /q build >nul 2>&1
del NordVPN_Guard.spec >nul 2>&1

echo [4/4] Done!
echo.
echo ============================================
echo   NordVPN_Guard.exe is in the dist\ folder
echo ============================================
echo.
echo Double-click NordVPN_Guard.exe to run it.
echo It will appear in your system tray.
echo.
pause
